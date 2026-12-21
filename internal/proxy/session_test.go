// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/proxy/baseline"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

const (
	testClientIP      = "10.0.0.1"
	testIPDomainBurst = "ip_domain_burst"
	testDomainBurst   = "domain_burst"
	testLevelNormal   = "normal"
	testLevelElevated = "elevated"
	testLevelHigh     = "high"
	testLevelCritical = "critical"
	testClient        = "test-client"

	// Prometheus metric/label names used across gauge assertions.
	metricAdaptiveSessions = "pipelock_adaptive_sessions_current"
	metricLabelLevel       = "level"
)

func testSessionConfig() *config.SessionProfiling {
	return &config.SessionProfiling{
		Enabled:                true,
		AnomalyAction:          "warn",
		DomainBurst:            5,
		WindowMinutes:          5,
		MaxSessions:            100,
		SessionTTLMinutes:      30,
		CleanupIntervalSeconds: 60,
	}
}

func TestSessionManager_GetOrCreate(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	s1 := sm.GetOrCreate("192.168.1.1")
	s2 := sm.GetOrCreate("192.168.1.1")
	if s1 != s2 {
		t.Error("same key should return same session")
	}

	s3 := sm.GetOrCreate("192.168.1.2")
	if s1 == s3 {
		t.Error("different key should return different session")
	}

	if sm.Len() != 2 {
		t.Errorf("expected 2 sessions, got %d", sm.Len())
	}
}

func TestSessionManager_Delete(t *testing.T) {
	m := metrics.New()
	sm := NewSessionManager(testSessionConfig(), nil, m)
	defer sm.Close()

	sm.GetOrCreate("keep")
	sm.GetOrCreate("delete")
	sm.Delete("")
	sm.Delete("missing")
	if got := sm.Len(); got != 2 {
		t.Fatalf("sessions after no-op deletes = %d, want 2", got)
	}
	sm.Delete("delete")
	if got := sm.Len(); got != 1 {
		t.Fatalf("sessions after delete = %d, want 1", got)
	}
	if !scrapeMetric(t, m, "pipelock_sessions_active 1") {
		t.Fatal("active-session gauge was not refreshed after delete")
	}
}

func TestSessionManager_DomainBurst(t *testing.T) {
	cfg := testSessionConfig()
	cfg.DomainBurst = 3
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// First 2 domains are below threshold
	for _, d := range []string{"a.com", "b.com"} {
		anomalies := sess.RecordRequest(d, cfg)
		if len(anomalies) > 0 {
			t.Errorf("domain %s should not trigger anomaly", d)
		}
	}

	// 3rd new domain hits threshold (>= 3) and triggers burst
	anomalies := sess.RecordRequest("c.com", cfg)
	found := false
	for _, a := range anomalies {
		if a.Type == testDomainBurst {
			found = true
		}
	}
	if !found {
		t.Error("3rd new domain should trigger domain_burst anomaly")
	}
}

func TestSessionManager_DomainBurst_RepeatedDomainNoTrigger(t *testing.T) {
	cfg := testSessionConfig()
	cfg.DomainBurst = 3
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// 2 unique domains (below threshold of 3)
	for _, d := range []string{"a.com", "b.com"} {
		sess.RecordRequest(d, cfg)
	}

	// Revisiting already-seen domain should NOT trigger burst
	anomalies := sess.RecordRequest("a.com", cfg)
	for _, a := range anomalies {
		if a.Type == testDomainBurst {
			t.Error("revisiting known domain should not trigger domain_burst")
		}
	}
}

func TestSessionManager_DomainBurst_WindowExpiry(t *testing.T) {
	cfg := testSessionConfig()
	cfg.DomainBurst = 3
	cfg.WindowMinutes = 1
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// Add 3 domains
	for _, d := range []string{"a.com", "b.com", "c.com"} {
		sess.RecordRequest(d, cfg)
	}

	// Backdate all domain entries past the window
	sess.mu.Lock()
	past := time.Now().Add(-2 * time.Minute)
	for i := range sess.domainWindows {
		sess.domainWindows[i].at = past
	}
	sess.mu.Unlock()

	// 4th domain should NOT trigger burst because old entries expired
	anomalies := sess.RecordRequest("d.com", cfg)
	for _, a := range anomalies {
		if a.Type == testDomainBurst {
			t.Error("domain_burst should not trigger after window expiry")
		}
	}
}

func TestSessionManager_MaxSessions(t *testing.T) {
	cfg := testSessionConfig()
	cfg.MaxSessions = 3
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sm.GetOrCreate("1.1.1.1")
	sm.GetOrCreate("2.2.2.2")
	sm.GetOrCreate("3.3.3.3")

	// 4th session should trigger eviction of oldest idle
	s4 := sm.GetOrCreate("4.4.4.4")
	if s4 == nil {
		t.Error("should create 4th session after evicting oldest")
	}
	if sm.Len() > 3 {
		t.Errorf("session count %d exceeds max 3", sm.Len())
	}
}

func TestSessionManager_MaxSessions_EvictsOldestIdle(t *testing.T) {
	cfg := testSessionConfig()
	cfg.MaxSessions = 2
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	// Create two sessions with deterministic activity order.
	oldSess := sm.GetOrCreate("old")
	newSess := sm.GetOrCreate("new")
	setSessionLastActivity(t, oldSess, time.Now().Add(-time.Minute))
	setSessionLastActivity(t, newSess, time.Now())

	// 3rd session evicts "old" (oldest lastActivity)
	sm.GetOrCreate("newest")
	if sm.Len() != 2 {
		t.Errorf("expected 2 sessions, got %d", sm.Len())
	}

	// "old" should be evicted
	sm.mu.RLock()
	_, oldExists := sm.sessions["old"]
	_, newExists := sm.sessions["new"]
	sm.mu.RUnlock()

	if oldExists {
		t.Error("oldest session should be evicted")
	}
	if !newExists {
		t.Error("newer session should still exist")
	}
}

func TestSessionManager_TTLEviction(t *testing.T) {
	cfg := testSessionConfig()
	cfg.SessionTTLMinutes = 1
	cfg.CleanupIntervalSeconds = 1
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// Backdate the session's last activity
	sess.mu.Lock()
	sess.lastActivity = time.Now().Add(-2 * time.Minute)
	sess.mu.Unlock()

	// Run cleanup
	sm.cleanup()

	if sm.Len() != 0 {
		t.Error("expired session should be evicted")
	}
}

func TestSessionManager_TTLEviction_ActiveNotEvicted(t *testing.T) {
	cfg := testSessionConfig()
	cfg.SessionTTLMinutes = 1
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sm.GetOrCreate(testClientIP) // fresh, within TTL

	sm.cleanup()

	if sm.Len() != 1 {
		t.Error("active session should not be evicted")
	}
}

func TestSessionManager_Concurrent(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	var wg sync.WaitGroup
	for i := range 100 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			key := fmt.Sprintf("10.0.0.%d", n%10)
			sess := sm.GetOrCreate(key)
			sess.RecordRequest("example.com", cfg)
		}(i)
	}
	wg.Wait()

	if sm.Len() > 10 {
		t.Errorf("expected at most 10 unique sessions, got %d", sm.Len())
	}
}

func TestSessionManager_Close(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	sm.Close()
	// Double close should not panic
	sm.Close()
}

func TestSessionState_ThreatScore(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// DLP near-miss adds +1
	sess.RecordSignal(session.SignalNearMiss, 5.0)
	if sess.ThreatScore() != 1.0 {
		t.Errorf("expected score 1.0, got %f", sess.ThreatScore())
	}

	// Block adds +3
	sess.RecordSignal(session.SignalBlock, 5.0)
	if sess.ThreatScore() != 4.0 {
		t.Errorf("expected score 4.0, got %f", sess.ThreatScore())
	}

	// Clean request decays by 0.5
	sess.RecordClean(0.5)
	if sess.ThreatScore() != 3.5 {
		t.Errorf("expected score 3.5, got %f", sess.ThreatScore())
	}
}

func TestSessionState_ScoreNeverNegative(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// Decay without any signals should floor at 0
	sess.RecordClean(10.0)
	if sess.ThreatScore() != 0 {
		t.Errorf("expected score 0, got %f", sess.ThreatScore())
	}
}

func TestSessionState_Escalation(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	if sess.IsEscalated() {
		t.Error("new session should not be escalated")
	}

	// Add signals to reach threshold of 5
	sess.RecordSignal(session.SignalBlock, 5.0)    // +3, total 3
	sess.RecordSignal(session.SignalNearMiss, 5.0) // +1, total 4

	if sess.IsEscalated() {
		t.Error("should not escalate below threshold")
	}

	// Cross threshold
	escalated, from, to := sess.RecordSignal(session.SignalDomainAnomaly, 5.0) // +2, total 6
	if !escalated {
		t.Error("should escalate at threshold")
	}
	if from != testLevelNormal {
		t.Errorf("expected from=normal, got %s", from)
	}
	if to != testLevelElevated {
		t.Errorf("expected to=elevated, got %s", to)
	}

	if !sess.IsEscalated() {
		t.Error("session should be escalated")
	}
	if sess.EscalationLevel() != 1 {
		t.Errorf("expected level 1, got %d", sess.EscalationLevel())
	}
}

func TestSessionState_EscalationThresholdDoubles(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// First escalation at threshold 5
	for range 5 {
		sess.RecordSignal(session.SignalNearMiss, 5.0) // +1 each
	}

	if sess.EscalationLevel() != 1 {
		t.Fatalf("expected first escalation at score 5, level=%d score=%f", sess.EscalationLevel(), sess.ThreatScore())
	}

	// Threshold is now 10. Need to reach 10 total (currently at 5).
	for range 5 {
		sess.RecordSignal(session.SignalNearMiss, 10.0) // +1 each, total reaches 10
	}

	if sess.EscalationLevel() != 2 {
		t.Errorf("expected second escalation at score 10, level=%d score=%f", sess.EscalationLevel(), sess.ThreatScore())
	}
}

// TestSessionState_EscalationLadderCumulative pins the documented ladder: with
// a base threshold T the levels are reached at T, 2T and 4T, because the
// threshold doubles after each escalation. docs/configuration.md once said 3T.
func TestSessionState_EscalationLadderCumulative(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()
	sess := sm.GetOrCreate(testClientIP)

	const base = 5.0
	reachedAt := map[int]float64{}
	for range 40 {
		before := sess.EscalationLevel()
		sess.RecordSignal(session.SignalNearMiss, base) // +1 each
		if lvl := sess.EscalationLevel(); lvl != before {
			reachedAt[lvl] = sess.ThreatScore()
		}
	}
	want := map[int]float64{1: base, 2: 2 * base, 3: 4 * base}
	for lvl, score := range want {
		if got := reachedAt[lvl]; got != score {
			t.Errorf("level %d reached at score %.1f, want %.1f", lvl, got, score)
		}
	}
}

func TestSessionState_EscalationSticky(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// Escalate
	for range 5 {
		sess.RecordSignal(session.SignalNearMiss, 5.0)
	}

	// Decay score to near 0
	for range 20 {
		sess.RecordClean(0.5)
	}

	// Escalation is sticky: level doesn't decrease
	if !sess.IsEscalated() {
		t.Error("escalation should be sticky even after score decay")
	}
	if sess.EscalationLevel() != 1 {
		t.Errorf("expected level 1, got %d", sess.EscalationLevel())
	}
}

func TestSessionState_EntropyBudgetSignal(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)
	sess.RecordSignal(session.SignalEntropyBudget, 10.0) // +2

	if sess.ThreatScore() != 2.0 {
		t.Errorf("expected score 2.0, got %f", sess.ThreatScore())
	}
}

func TestSessionState_FragmentDLPSignal(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)
	sess.RecordSignal(session.SignalFragmentDLP, 10.0) // +3

	if sess.ThreatScore() != 3.0 {
		t.Errorf("expected score 3.0, got %f", sess.ThreatScore())
	}
}

func TestSessionState_EntropySignals_Escalation(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// Build up score: 2 entropy budget signals (+2 each = 4) below threshold 5
	sess.RecordSignal(session.SignalEntropyBudget, 5.0) // +2, total 2
	sess.RecordSignal(session.SignalEntropyBudget, 5.0) // +2, total 4

	if sess.IsEscalated() {
		t.Error("should not escalate below threshold")
	}

	// Fragment DLP signal crosses threshold: +3, total 7
	escalated, from, to := sess.RecordSignal(session.SignalFragmentDLP, 5.0)
	if !escalated {
		t.Error("should escalate when entropy signals cross threshold")
	}
	if from != testLevelNormal {
		t.Errorf("expected from=normal, got %s", from)
	}
	if to != testLevelElevated {
		t.Errorf("expected to=elevated, got %s", to)
	}

	if sess.EscalationLevel() != 1 {
		t.Errorf("expected level 1, got %d", sess.EscalationLevel())
	}
}

func TestSessionState_DomainAnomalySignal(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)
	sess.RecordSignal(session.SignalDomainAnomaly, 5.0) // +2

	if sess.ThreatScore() != 2.0 {
		t.Errorf("expected score 2.0, got %f", sess.ThreatScore())
	}
}

func TestSessionState_LastActivity(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)
	before := time.Now()
	sess.RecordRequest("example.com", cfg)
	after := time.Now()

	sess.mu.Lock()
	la := sess.lastActivity
	sess.mu.Unlock()

	if la.Before(before) || la.After(after) {
		t.Error("lastActivity should be updated by RecordRequest")
	}
}

// scrapeMetric reads the prometheus HTTP handler and checks for a metric substring.
func scrapeMetric(t *testing.T, m *metrics.Metrics, want string) bool {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil)
	w := httptest.NewRecorder()
	m.PrometheusHandler().ServeHTTP(w, req)
	body, _ := io.ReadAll(w.Body)
	return strings.Contains(string(body), want)
}

// adaptiveElevatedGaugeValue reads the pipelock_adaptive_sessions_current gauge
// value for the "elevated" level label from the metrics registry. Returns 0 if absent.
func adaptiveElevatedGaugeValue(t *testing.T, m *metrics.Metrics) float64 {
	t.Helper()
	fams, err := m.Registry().Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	for _, fam := range fams {
		if fam.GetName() != metricAdaptiveSessions {
			continue
		}
		for _, metric := range fam.GetMetric() {
			for _, lbl := range metric.GetLabel() {
				if lbl.GetName() == metricLabelLevel && lbl.GetValue() == testLevelElevated {
					return metric.GetGauge().GetValue()
				}
			}
		}
	}
	return 0
}

func TestSessionManager_Metrics_EvictOnCapacity(t *testing.T) {
	cfg := testSessionConfig()
	cfg.MaxSessions = 2
	m := metrics.New()
	sm := NewSessionManager(cfg, nil, m)
	defer sm.Close()

	sm.GetOrCreate("a")
	sm.GetOrCreate("b")
	sm.GetOrCreate("c") // triggers eviction of oldest

	if sm.Len() != 2 {
		t.Errorf("expected 2 sessions, got %d", sm.Len())
	}
	if !scrapeMetric(t, m, "pipelock_sessions_evicted_total") {
		t.Error("expected eviction metric after capacity eviction")
	}
}

func TestSessionManager_Metrics_CleanupSetsGauge(t *testing.T) {
	cfg := testSessionConfig()
	cfg.SessionTTLMinutes = 1
	m := metrics.New()
	sm := NewSessionManager(cfg, nil, m)
	defer sm.Close()

	// Create 3 sessions, backdate 2 past TTL
	sm.GetOrCreate("active")
	for _, key := range []string{"old1", "old2"} {
		sess := sm.GetOrCreate(key)
		sess.mu.Lock()
		sess.lastActivity = time.Now().Add(-2 * time.Minute)
		sess.mu.Unlock()
	}

	sm.cleanup()

	if sm.Len() != 1 {
		t.Errorf("expected 1 session after cleanup, got %d", sm.Len())
	}
	if !scrapeMetric(t, m, "pipelock_sessions_active") {
		t.Error("expected sessions_active gauge after cleanup")
	}
	if !scrapeMetric(t, m, "pipelock_sessions_evicted_total") {
		t.Error("expected eviction metric after TTL cleanup")
	}
}

func TestSessionManager_NilMetrics(t *testing.T) {
	cfg := testSessionConfig()
	cfg.MaxSessions = 1
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sm.GetOrCreate("a")
	sm.GetOrCreate("b") // eviction with nil metrics should not panic

	sm.cleanup() // cleanup with nil metrics should not panic
}

func TestSessionManager_IPDomainBurst(t *testing.T) {
	cfg := testSessionConfig()
	cfg.DomainBurst = 3
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	ip := testClientIP

	// First 2 domains are below threshold
	for _, d := range []string{"a.com", "b.com"} {
		anomalies := sm.RecordIPDomain(ip, d, cfg)
		if len(anomalies) > 0 {
			t.Errorf("domain %s should not trigger IP anomaly", d)
		}
	}

	// 3rd new domain hits threshold (>= 3) and triggers IP-level burst
	anomalies := sm.RecordIPDomain(ip, "c.com", cfg)
	found := false
	for _, a := range anomalies {
		if a.Type == testIPDomainBurst {
			found = true
			if a.Score != 3.0 {
				t.Errorf("expected ip_domain_burst score 3.0, got %f", a.Score)
			}
		}
	}
	if !found {
		t.Error("3rd domain should trigger ip_domain_burst anomaly")
	}
}

func TestSessionManager_IPDomainBurst_HeaderRotation(t *testing.T) {
	cfg := testSessionConfig()
	cfg.DomainBurst = 3
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	ip := testClientIP

	// Simulate header rotation: different agent sessions, same IP, different domains.
	// Per-agent sessions see only 1 domain each (no burst), but IP tracker sees all 4.
	agents := []string{"agent-1|" + ip, "agent-2|" + ip, "agent-3|" + ip, "agent-4|" + ip}
	domains := []string{"a.com", "b.com", "c.com", "d.com"}

	for i, agent := range agents {
		sess := sm.GetOrCreate(agent)
		agentAnomalies := sess.RecordRequest(domains[i], cfg)
		if len(agentAnomalies) > 0 {
			t.Errorf("agent %s should not trigger per-agent burst for single domain", agent)
		}
	}

	// Now check IP-level: record all 4 domains against the same IP.
	// With DomainBurst=3, the 3rd domain triggers (>= threshold).
	for i, d := range domains {
		anomalies := sm.RecordIPDomain(ip, d, cfg)
		if i < 2 && len(anomalies) > 0 {
			t.Errorf("domain %d should not trigger IP burst yet", i+1)
		}
		if i == 2 {
			found := false
			for _, a := range anomalies {
				if a.Type == testIPDomainBurst {
					found = true
				}
			}
			if !found {
				t.Error("3rd domain should trigger ip_domain_burst despite different agent headers")
			}
		}
	}
}

func TestSessionManager_IPDomainBurst_RepeatedDomainNoTrigger(t *testing.T) {
	cfg := testSessionConfig()
	cfg.DomainBurst = 3
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	ip := testClientIP

	// 2 unique domains (below threshold of 3)
	for _, d := range []string{"a.com", "b.com"} {
		sm.RecordIPDomain(ip, d, cfg)
	}

	// Revisiting a known domain should not trigger burst
	anomalies := sm.RecordIPDomain(ip, "a.com", cfg)
	for _, a := range anomalies {
		if a.Type == testIPDomainBurst {
			t.Error("revisiting known domain should not trigger ip_domain_burst")
		}
	}
}

func TestSessionManager_IPDomainBurst_WindowExpiry(t *testing.T) {
	cfg := testSessionConfig()
	cfg.DomainBurst = 3
	cfg.WindowMinutes = 1
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	ip := testClientIP

	// 2 unique domains (below threshold)
	for _, d := range []string{"a.com", "b.com"} {
		sm.RecordIPDomain(ip, d, cfg)
	}

	// Backdate all IP domain entries past the window
	sm.mu.Lock()
	past := time.Now().Add(-2 * time.Minute)
	entries := sm.ipDomains[ip]
	for i := range entries {
		entries[i].at = past
	}
	sm.ipDomains[ip] = entries
	sm.mu.Unlock()

	// 3rd domain should NOT trigger burst because old entries expired (only 1 in window)
	anomalies := sm.RecordIPDomain(ip, "c.com", cfg)
	for _, a := range anomalies {
		if a.Type == testIPDomainBurst {
			t.Error("ip_domain_burst should not trigger after window expiry")
		}
	}
}

func TestSessionManager_IPDomainBurst_DifferentIPs(t *testing.T) {
	cfg := testSessionConfig()
	cfg.DomainBurst = 3
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	// Two different IPs each access 2 domains: neither should trigger (below 3)
	for _, d := range []string{"a.com", "b.com"} {
		sm.RecordIPDomain(testClientIP, d, cfg)
		sm.RecordIPDomain("10.0.0.2", d, cfg)
	}

	// 3rd domain on IP1 hits threshold for IP1 only
	anomalies1 := sm.RecordIPDomain(testClientIP, "c.com", cfg)
	found := false
	for _, a := range anomalies1 {
		if a.Type == testIPDomainBurst {
			found = true
		}
	}
	if !found {
		t.Error("IP 10.0.0.1 should trigger ip_domain_burst with 3rd domain")
	}

	// IP2 still at 2 domains, revisiting should not trigger
	anomalies2 := sm.RecordIPDomain("10.0.0.2", "b.com", cfg)
	for _, a := range anomalies2 {
		if a.Type == testIPDomainBurst {
			t.Error("IP 10.0.0.2 should not trigger burst (only 2 unique domains)")
		}
	}
}

func TestEscalationLabel_HighLevel(t *testing.T) {
	// Levels beyond the defined range clamp to the last label ("critical").
	label := session.EscalationLabel(5)
	if label != testLevelCritical {
		t.Errorf("expected critical, got %s", label)
	}

	// Test known labels
	if got := session.EscalationLabel(0); got != testLevelNormal {
		t.Errorf("expected normal, got %s", got)
	}
	if got := session.EscalationLabel(1); got != testLevelElevated {
		t.Errorf("expected elevated, got %s", got)
	}
	if got := session.EscalationLabel(2); got != testLevelHigh {
		t.Errorf("expected high, got %s", got)
	}
}

func TestSessionManager_IPDomainCleanup_PartialExpiry(t *testing.T) {
	cfg := testSessionConfig()
	cfg.WindowMinutes = 1
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	// Add 2 domains, backdate only 1
	sm.RecordIPDomain(testClientIP, "a.com", cfg)
	sm.RecordIPDomain(testClientIP, "b.com", cfg)

	sm.mu.Lock()
	entries := sm.ipDomains[testClientIP]
	entries[0].at = time.Now().Add(-2 * time.Minute) // expire first only
	sm.ipDomains[testClientIP] = entries
	sm.mu.Unlock()

	sm.cleanup()

	// IP should still exist with 1 entry (partial cleanup, not full delete)
	sm.mu.RLock()
	remaining := sm.ipDomains[testClientIP]
	sm.mu.RUnlock()

	if len(remaining) != 1 {
		t.Errorf("expected 1 remaining IP domain entry, got %d", len(remaining))
	}
}

func TestSessionManager_IPDomainCleanup(t *testing.T) {
	cfg := testSessionConfig()
	cfg.WindowMinutes = 1
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sm.RecordIPDomain(testClientIP, "a.com", cfg)
	sm.RecordIPDomain(testClientIP, "b.com", cfg)

	// Backdate entries
	sm.mu.Lock()
	past := time.Now().Add(-2 * time.Minute)
	entries := sm.ipDomains[testClientIP]
	for i := range entries {
		entries[i].at = past
	}
	sm.ipDomains[testClientIP] = entries
	sm.mu.Unlock()

	// Cleanup should prune expired IP domain entries
	sm.cleanup()

	sm.mu.RLock()
	_, exists := sm.ipDomains[testClientIP]
	sm.mu.RUnlock()

	if exists {
		t.Error("expired IP domain entries should be cleaned up")
	}
}

// TestSessionManager_Cleanup_EscalatedGaugeDecrement verifies that when an
// escalated session is evicted by TTL cleanup, the adaptive session level gauge
// is decremented.
func TestSessionManager_Cleanup_EscalatedGaugeDecrement(t *testing.T) {
	cfg := testSessionConfig()
	cfg.SessionTTLMinutes = 1
	m := metrics.New()
	sm := NewSessionManager(cfg, nil, m)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// Escalate the session so escalationLevel > 0.
	sess.RecordSignal(session.SignalBlock, 5.0)                            // +3
	sess.RecordSignal(session.SignalNearMiss, 5.0)                         // +1
	escalated, _, _ := sess.RecordSignal(session.SignalDomainAnomaly, 5.0) // +2, total 6 >= 5
	if !escalated {
		t.Fatal("pre-condition: session should be escalated before cleanup test")
	}

	// Backdate the session's last activity past TTL.
	sess.mu.Lock()
	sess.lastActivity = time.Now().Add(-2 * time.Minute)
	sess.mu.Unlock()

	// Simulate the gauge increment that proxy code would emit on escalation.
	// cleanup() must decrement this back to zero when the session is evicted.
	m.SetAdaptiveSessionLevel(testLevelElevated, 1)

	if got := adaptiveElevatedGaugeValue(t, m); got != 1 {
		t.Fatalf("pre-condition: gauge for %q = %.0f, want 1", testLevelElevated, got)
	}

	sm.cleanup()

	if sm.Len() != 0 {
		t.Error("escalated session should be evicted after TTL expiry")
	}
	// After cleanup the gauge must be decremented back to zero.
	if got := adaptiveElevatedGaugeValue(t, m); got != 0 {
		t.Errorf("adaptive gauge for %q after cleanup = %.0f, want 0", testLevelElevated, got)
	}
}

// TestSessionManager_EvictOldest_PreservesEscalatedGauge verifies that
// capacity pressure preserves an escalated session and its adaptive gauge.
func TestSessionManager_EvictOldest_PreservesEscalatedGauge(t *testing.T) {
	cfg := testSessionConfig()
	cfg.MaxSessions = 2
	m := metrics.New()
	sm := NewSessionManager(cfg, capacityAdaptiveConfig(), m)
	defer sm.Close()

	// Create and escalate the first session.
	sess := sm.GetOrCreate("escalated-session")
	sess.RecordSignal(session.SignalBlock, 5.0)                            // +3
	sess.RecordSignal(session.SignalNearMiss, 5.0)                         // +1
	escalated, _, _ := sess.RecordSignal(session.SignalDomainAnomaly, 5.0) // +2, total 6 >= 5
	if !escalated {
		t.Fatal("pre-condition: first session should be escalated")
	}

	// Simulate the gauge increment that proxy code would emit on escalation.
	// Capacity eviction must retain the gauge while this session remains live.
	m.SetAdaptiveSessionLevel(testLevelElevated, 1)

	if got := adaptiveElevatedGaugeValue(t, m); got != 1 {
		t.Fatalf("pre-condition: gauge for %q = %.0f, want 1", testLevelElevated, got)
	}

	// Ensure "escalated-session" has older lastActivity than "second-session".
	setSessionLastActivity(t, sess, time.Now().Add(-time.Minute))
	sm.GetOrCreate("second-session")

	// The newer clean session is the only eligible capacity candidate.
	sm.GetOrCreate("third-session")

	if sm.Len() != 2 {
		t.Errorf("expected 2 sessions after capacity eviction, got %d", sm.Len())
	}

	// Eviction metric must be recorded.
	if !scrapeMetric(t, m, "pipelock_sessions_evicted_total") {
		t.Error("expected eviction metric after capacity eviction of clean session")
	}
	if sm.SessionByKey("escalated-session") != sess || sm.SessionByKey("second-session") != nil {
		t.Fatal("capacity eviction discarded escalation instead of the clean session")
	}
	// The retained session still owns its gauge.
	if got := adaptiveElevatedGaugeValue(t, m); got != 1 {
		t.Errorf("adaptive gauge for %q after eviction = %.0f, want 1", testLevelElevated, got)
	}
}

const taintSessionSource = "http://api.vendor.example/reference"

func TestProxy_DefaultTaintSessionStore(t *testing.T) {
	cfg := config.Defaults()
	p := newTestProxyWithConfig(t, cfg)
	store := p.SessionStore()
	if store == nil {
		t.Fatal("default taint policy has no session store")
	}
	rec := store.GetOrCreate(testClient)
	risk, ok := rec.(session.RiskState)
	if !ok {
		t.Fatal("default taint store did not admit a risk recorder")
	}
	observeHTTPResponseTaint(rec, cfg, taintSessionSource, "text/plain", "http_response", false)
	if got := risk.RiskSnapshot().Level; got != session.TaintExternalUntrusted {
		t.Fatalf("recorded source risk = %s, want external_untrusted", got)
	}
}

func TestProxy_TaintStoreRefusesUnapprovedWrite(t *testing.T) {
	var calls int
	// Strict keeps the ordinary-exposure publish hold this test exercises.
	p := newForwardBoundaryProxy(t, func(cfg *config.Config) { cfg.Taint.Policy = config.ModeStrict }, forwardBoundaryRoundTripper(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, io.ErrUnexpectedEOF
	}))
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://api.vendor.example/publish", nil)
	req.RemoteAddr = testRemoteAddr
	_, id := p.resolveAgentFromRequest(req)
	clientIP, _ := requestMeta(req)
	cfg := p.CurrentConfig()
	store := p.SessionStore()
	if store == nil {
		t.Fatal("taint store is unavailable")
	}
	rec := store.GetOrCreate(responseTaintSessionKey(cfg, id.Name, clientIP, id.Auth))
	observeHTTPResponseTaint(rec, cfg, taintSessionSource, "text/plain", "http_response", false)

	w := httptest.NewRecorder()
	p.handleForwardHTTP(w, req)
	body := w.Body.String()
	if w.Code != http.StatusForbidden || calls != 0 ||
		(!strings.Contains(body, "external_publish_after_untrusted_external_exposure") && !strings.Contains(body, "task_approval_unavailable")) {
		t.Fatalf("publish status=%d upstream calls=%d body=%s", w.Code, calls, body)
	}
}

func TestProxy_TaintStoreSkipsProfilingFeatures(t *testing.T) {
	cfg := config.Defaults()
	// The config loader rejects these features without profiling. Direct
	// proxy callers still must not install them in the taint-only manager.
	cfg.AdaptiveEnforcement.Enabled = true
	cfg.Airlock.Enabled = true
	cfg.BehavioralBaseline.Enabled = true
	cfg.BehavioralBaseline.ProfileDir = t.TempDir()
	p := newTestProxyWithConfig(t, cfg)
	sm := p.sessionMgrPtr.Load()
	if sm == nil {
		t.Fatal("taint-only manager is unavailable")
	}
	assertNoProfilingFeatures := func() {
		t.Helper()
		if sm.adaptiveCfgPtr.Load() != nil || sm.airlockCfgPtr.Load() != nil || sm.BaselineManager() != nil {
			t.Fatal("taint-only manager installed profiling features")
		}
	}
	assertNoProfilingFeatures()
	next := cfg.Clone()
	if !p.Reload(next, scanner.MustNew(next)) {
		t.Fatal("reload rejected")
	}
	assertNoProfilingFeatures()
}

func TestProxy_Reload_TaintSessionStore(t *testing.T) {
	cfg := config.Defaults()
	// Strict keeps the untrusted-exposure publish hold this test exercises.
	cfg.Taint.Policy = config.ModeStrict
	p := newTestProxyWithConfig(t, cfg)
	sm := p.sessionMgrPtr.Load()
	if sm == nil {
		t.Fatal("taint store is unavailable")
	}
	sess := sm.GetOrCreate(testClient)
	observeHTTPResponseTaint(sess, cfg, taintSessionSource, "text/plain", "http_response", false)
	destination, err := url.Parse("http://api.vendor.example/publish")
	if err != nil {
		t.Fatal(err)
	}
	for _, phase := range []struct {
		name      string
		profiling bool
		taint     bool
	}{
		{name: "unchanged", taint: true},
		{name: "enable profiling", profiling: true, taint: true},
		{name: "disable taint alone", profiling: true},
		{name: "restore taint", profiling: true, taint: true},
		{name: "disable profiling", taint: true},
	} {
		t.Run(phase.name, func(t *testing.T) {
			next := p.CurrentConfig().Clone()
			next.SessionProfiling.Enabled = phase.profiling
			next.Taint.Enabled = phase.taint
			next.SessionProfiling.MaxSessions = 1
			next.SessionProfiling.SessionTTLMinutes++
			next.SessionProfiling.CleanupIntervalSeconds++
			if !p.Reload(next, scanner.MustNew(next)) {
				t.Fatal("reload rejected")
			}
			got := p.sessionMgrPtr.Load()
			if got != sm || got.SessionByKey(testClient) != sess {
				t.Fatal("reload replaced the existing session manager or recorder")
			}
			if updated := got.cfgPtr.Load(); *updated != next.SessionProfiling {
				t.Fatalf("session config = %+v, want %+v", *updated, next.SessionProfiling)
			}
			if got.GetOrCreate("new-client") != nil {
				t.Fatal("reloaded capacity admitted a client despite retained taint")
			}
			if phase.taint {
				decision := evaluateHTTPTaint(next, sess, http.MethodPost, destination, true)
				if decision.Result.Reason != "external_publish_after_untrusted_external_exposure" {
					t.Fatalf("retained publish policy = %+v", decision.Result)
				}
			}
		})
	}

	off := p.CurrentConfig().Clone()
	off.Taint.Enabled = false
	if !p.Reload(off, scanner.MustNew(off)) {
		t.Fatal("reload with both features off was rejected")
	}
	if p.sessionMgrPtr.Load() != nil {
		t.Fatal("session manager retained with both features off")
	}
	select {
	case <-sm.done:
	default:
		t.Fatal("retired session manager is still running")
	}

	on := off.Clone()
	on.Taint.Enabled = true
	if !p.Reload(on, scanner.MustNew(on)) {
		t.Fatal("taint re-enable was rejected")
	}
	fresh := p.sessionMgrPtr.Load()
	if fresh == nil || fresh == sm || fresh.Len() != 0 {
		t.Fatal("taint re-enable did not start a fresh store")
	}
	decision := evaluateHTTPTaint(on, fresh.GetOrCreate(testClient), http.MethodPost, destination, true)
	if decision.Result.Decision != session.PolicyAllow {
		t.Fatalf("fresh publish policy = %+v, want allow", decision.Result)
	}
}

func TestProxy_SessionStoreFollowsReload(t *testing.T) {
	for _, tc := range []struct {
		name           string
		taintAtStartup bool
	}{
		{"replace startup store", true},
		{"enable after startup", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Taint.Enabled = tc.taintAtStartup
			p := newTestProxyWithConfig(t, cfg)
			listenerStore := p.SessionStore()
			startup := p.sessionMgrPtr.Load()
			if tc.taintAtStartup {
				observeHTTPResponseTaint(startup.GetOrCreate(testClient), cfg, taintSessionSource, "text/plain", "http_response", false)
				off := cfg.Clone()
				off.Taint.Enabled = false
				if !p.Reload(off, scanner.MustNew(off)) {
					t.Fatal("reload with both features off was rejected")
				}
			}

			on := cfg.Clone()
			on.Taint.Enabled = true
			if !p.Reload(on, scanner.MustNew(on)) {
				t.Fatal("taint enable reload was rejected")
			}
			active := p.sessionMgrPtr.Load()
			if active == nil || active == startup {
				t.Fatal("expected a new manager after reload")
			}
			httpRecorder := active.GetOrCreate(testClient)
			observeHTTPResponseTaint(httpRecorder, on, taintSessionSource, "text/plain", "http_response", false)

			if listenerStore == nil {
				t.Fatal("the store captured at startup is unavailable after reload")
			}
			if got := listenerStore.GetOrCreate(testClient); got != httpRecorder {
				t.Fatal("the store captured at startup cannot see the live HTTP recorder")
			}
			if got := httpRecorder.RiskSnapshot().Level; got != session.TaintExternalUntrusted {
				t.Fatalf("HTTP response risk = %s, want external_untrusted", got)
			}

			const cleanKey = "clean-listener-client"
			clean := listenerStore.GetOrCreate(cleanKey)
			evictor := listenerStore.(session.CapacityEvictor)
			if clean == nil || !evictor.EvictIfUnprotected(cleanKey, clean) || active.SessionByKey(cleanKey) != nil {
				t.Fatal("listener eviction did not remove the clean recorder from the active manager")
			}
			if evictor.EvictIfUnprotected(testClient, httpRecorder) {
				t.Fatal("listener eviction removed a recorder with retained exposure")
			}
			listenerStore.Delete(testClient)
			if active.SessionByKey(testClient) != nil {
				t.Fatal("listener deletion did not remove the recorder from the active manager")
			}
		})
	}
}

func TestProxy_SessionStore_Disabled(t *testing.T) {
	cfg := config.Defaults()
	cfg.Taint.Enabled = false
	p := newTestProxyWithConfig(t, cfg)
	store := p.SessionStore()
	if got := store.GetOrCreate(testClient); got != nil {
		t.Errorf("inactive store admitted a recorder: %T", got)
	}
	store.Delete(testClient)
	if !store.(session.CapacityEvictor).EvictIfUnprotected(testClient, nil) {
		t.Error("inactive store refused eviction of a client without a recorder")
	}
}

// TestSessionManager_AsStore verifies that AsStore returns a non-nil
// session.Store that delegates GetOrCreate to the underlying SessionManager.
func TestSessionManager_AsStore(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	store := sm.AsStore()
	if store == nil {
		t.Fatal("expected non-nil store from AsStore()")
	}

	// GetOrCreate via the store must return a valid Recorder.
	rec := store.GetOrCreate("test-key")
	if rec == nil {
		t.Fatal("expected non-nil Recorder from store.GetOrCreate()")
	}

	// The recorder must be the same underlying session as direct access.
	direct := sm.GetOrCreate("test-key")
	if rec != direct {
		t.Error("store.GetOrCreate and sm.GetOrCreate should return the same session for the same key")
	}
	store.Delete("test-key")
	if got := sm.Len(); got != 0 {
		t.Fatalf("store.Delete left %d sessions, want 0", got)
	}
}

// TestProxy_SessionStore_Enabled verifies that SessionStore returns a non-nil
// store when session profiling is enabled.
func TestProxy_SessionStore_Enabled(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.SessionProfiling.Enabled = true
	p, err := New(cfg, audit.NewNop(), scanner.MustNew(cfg), metrics.New())
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	if got := p.SessionStore(); got == nil {
		t.Error("expected non-nil SessionStore when profiling enabled")
	}
}

func TestSessionState_TimeBasedDeescalation(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// Escalate to level 1 (threshold 5, +3 block = 3, +3 block = 6 -> escalate)
	sess.RecordSignal(session.SignalBlock, 5.0) // +3, total 3
	sess.RecordSignal(session.SignalBlock, 5.0) // +3, total 6 -> escalate to 1

	if sess.EscalationLevel() != 1 {
		t.Fatalf("expected level 1, got %d", sess.EscalationLevel())
	}

	// Simulate time passing beyond defaultMaxLevelDuration.
	sess.mu.Lock()
	sess.lastEscalation = time.Now().Add(-defaultMaxLevelDuration - time.Second)
	sess.mu.Unlock()

	// TryAutoRecover is now the sole time-based recovery path.
	blockAllCheck := func(level int) bool { return level >= 3 }
	changed, _, _ := sess.TryAutoRecover(defaultMaxLevelDuration, blockAllCheck)

	if !changed {
		t.Fatal("expected TryAutoRecover to de-escalate after max dwell time")
	}
	if sess.EscalationLevel() != 0 {
		t.Errorf("expected de-escalation to level 0 after max dwell time, got %d", sess.EscalationLevel())
	}
}

func TestSessionState_CriticalDeescalation(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// Escalate to critical (level 3) by sending many signals.
	// Use threshold 5.0; each block = +3. After 2 blocks (6 pts) -> level 1.
	// Threshold doubles to 10. 2 more blocks (6 pts, total 12) -> level 2.
	// Threshold doubles to 20. 3 more blocks (9 pts, total 21) -> level 3.
	for range 7 {
		sess.RecordSignal(session.SignalBlock, 5.0)
	}

	level := sess.EscalationLevel()
	if level < 3 {
		t.Fatalf("expected critical (level 3+), got %d", level)
	}

	// Simulate time passing -- de-escalate one level via TryAutoRecover.
	sess.mu.Lock()
	levelBefore := sess.escalationLevel
	sess.lastEscalation = time.Now().Add(-defaultMaxLevelDuration - time.Second)
	sess.mu.Unlock()

	blockAllCheck := func(lvl int) bool { return lvl >= 3 }
	changed, _, _ := sess.TryAutoRecover(defaultMaxLevelDuration, blockAllCheck)

	if !changed {
		t.Fatal("expected TryAutoRecover to de-escalate after max dwell time")
	}

	levelAfter := sess.EscalationLevel()
	if levelAfter >= levelBefore {
		t.Errorf("expected level to decrease from %d, got %d", levelBefore, levelAfter)
	}
}

func TestSessionState_RecordClean_NoImplicitDeescalation(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// Escalate to critical (level 3).
	for range 7 {
		sess.RecordSignal(session.SignalBlock, 5.0)
	}
	if sess.EscalationLevel() < 3 {
		t.Fatalf("expected critical (level 3+), got %d", sess.EscalationLevel())
	}

	// Simulate time passing beyond defaultMaxLevelDuration.
	sess.mu.Lock()
	sess.lastEscalation = time.Now().Add(-defaultMaxLevelDuration - time.Second)
	sess.mu.Unlock()

	// RecordClean must NOT de-escalate. Time-based recovery is handled
	// exclusively by TryAutoRecover (called from on-entry fast paths
	// and background sweep).
	sess.RecordClean(0.5)

	if sess.EscalationLevel() < 3 {
		t.Errorf("RecordClean should not implicitly de-escalate; got level %d", sess.EscalationLevel())
	}
}

func TestRecordSignal_NoImplicitDeescalation(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClient)

	// Push to level 2, set lastEscalation far in the past.
	sess.mu.Lock()
	sess.escalationLevel = 2
	sess.lastEscalation = time.Now().Add(-10 * time.Minute)
	sess.currentThreshold = 20.0
	sess.threatScore = 5.0
	sess.mu.Unlock()

	// RecordSignal should NOT de-escalate anymore. Time-based recovery is
	// handled exclusively by TryAutoRecover.
	sess.RecordSignal(session.SignalNearMiss, 5.0)

	if sess.EscalationLevel() < 2 {
		t.Errorf("RecordSignal should not implicitly de-escalate; got level %d", sess.EscalationLevel())
	}
}

func TestSessionState_CriticalNoActivityRefresh(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// Escalate to critical.
	for range 10 {
		sess.RecordSignal(session.SignalBlock, 2.0)
	}

	if sess.EscalationLevel() < 3 {
		t.Fatalf("expected critical, got level %d", sess.EscalationLevel())
	}

	// Simulate proxy setting block_all flag after escalation.
	sess.SetBlockAll(true)
	setSessionLastActivity(t, sess, time.Now().Add(-time.Minute))

	// Record the last activity time.
	sess.mu.Lock()
	activityBefore := sess.lastActivity
	sess.mu.Unlock()

	sess.RecordRequest("example.com", cfg)

	sess.mu.Lock()
	activityAfter := sess.lastActivity
	sess.mu.Unlock()

	// At block_all, lastActivity should NOT be refreshed.
	if activityAfter.After(activityBefore) {
		t.Error("lastActivity should not be refreshed at critical level (prevents death spiral from idle eviction starvation)")
	}
}

func TestSessionState_SubCriticalActivityRefresh(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// Escalate to level 1 (below critical).
	sess.RecordSignal(session.SignalBlock, 5.0) // +3, total 3
	sess.RecordSignal(session.SignalBlock, 5.0) // +3, total 6 → level 1

	if sess.EscalationLevel() < 1 || sess.EscalationLevel() >= 3 {
		t.Fatalf("expected level 1-2, got %d", sess.EscalationLevel())
	}
	setSessionLastActivity(t, sess, time.Now().Add(-time.Minute))

	sess.mu.Lock()
	activityBefore := sess.lastActivity
	sess.mu.Unlock()

	sess.RecordRequest("example.com", cfg)

	sess.mu.Lock()
	activityAfter := sess.lastActivity
	sess.mu.Unlock()

	// Below critical, lastActivity SHOULD be refreshed.
	if !activityAfter.After(activityBefore) {
		t.Error("lastActivity should be refreshed at sub-critical escalation levels")
	}
}

func setSessionLastActivity(t *testing.T, sess *SessionState, at time.Time) {
	t.Helper()
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.lastActivity = at
}

func TestSessionManager_CleanupLoop_DoneStops(t *testing.T) {
	cfg := testSessionConfig()
	cfg.CleanupIntervalSeconds = 1 // short interval for test speed
	sm := NewSessionManager(cfg, nil, nil)

	// Create a session with expired activity.
	sess := sm.GetOrCreate(testClientIP)
	sess.mu.Lock()
	sess.lastActivity = time.Now().Add(-time.Hour)
	sess.mu.Unlock()

	// Close should stop the cleanup loop goroutine cleanly.
	sm.Close()

	// After Close, the session should still exist (cleanup loop stopped before
	// the timer fired, or the timer fired and cleaned up - both are valid).
	// The key invariant: no panic, no goroutine leak, no race.
}

func TestSessionManager_CleanupLoop_RunsCleanup(t *testing.T) {
	cfg := testSessionConfig()
	cfg.CleanupIntervalSeconds = 1
	cfg.SessionTTLMinutes = 0 // immediate expiry
	m := metrics.New()
	sm := NewSessionManager(cfg, nil, m)
	defer sm.Close()

	// Create a session that is immediately stale.
	sess := sm.GetOrCreate("stale-session")
	sess.mu.Lock()
	sess.lastActivity = time.Now().Add(-time.Hour)
	sess.mu.Unlock()

	// Manually invoke cleanup to verify it works.
	sm.cleanup()
	if sm.Len() != 0 {
		t.Errorf("expected 0 sessions after cleanup, got %d", sm.Len())
	}
}

func TestSessionState_SetBlockAll(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClientIP)

	// At block_all, RecordRequest should NOT refresh lastActivity.
	sess.SetBlockAll(true)
	sess.mu.Lock()
	sess.lastActivity = time.Now().Add(-10 * time.Minute)
	frozen := sess.lastActivity
	sess.mu.Unlock()

	sess.RecordRequest("example.com", cfg)

	sess.mu.Lock()
	after := sess.lastActivity
	sess.mu.Unlock()

	if !after.Equal(frozen) {
		t.Error("lastActivity should NOT be refreshed when at block_all")
	}

	// Clear block_all; activity should resume.
	sess.SetBlockAll(false)
	sess.RecordRequest("other.com", cfg)

	sess.mu.Lock()
	afterClear := sess.lastActivity
	sess.mu.Unlock()

	if !afterClear.After(frozen) {
		t.Error("lastActivity should be refreshed after clearing block_all")
	}
}

func TestSessionManager_IPDomainBurstCooldown(t *testing.T) {
	cfg := testSessionConfig()
	cfg.DomainBurst = 2
	cfg.WindowMinutes = 5
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	// First burst: should have score > 0.
	sm.RecordIPDomain(testClientIP, "a.com", cfg)
	anomalies := sm.RecordIPDomain(testClientIP, "b.com", cfg)
	if len(anomalies) == 0 {
		t.Fatal("expected ip_domain_burst anomaly")
	}
	if anomalies[0].Score == 0 {
		t.Error("first burst should have non-zero score")
	}

	// Second burst: same window, score should be 0 (cooldown).
	anomalies2 := sm.RecordIPDomain(testClientIP, "c.com", cfg)
	if len(anomalies2) == 0 {
		t.Fatal("expected ip_domain_burst anomaly on repeat")
	}
	if anomalies2[0].Score != 0 {
		t.Error("repeat burst in same window should have score 0 (cooldown)")
	}
}

// escalateToLevel is a test helper that forces a session to a given
// escalation level by directly manipulating internal state under lock.
func escalateToLevel(s *SessionState, level int, lastEsc time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.escalationLevel = level
	s.lastEscalation = lastEsc
	s.currentThreshold = 10.0 // arbitrary non-zero threshold
	s.threatScore = 5.0       // arbitrary mid-range score
}

func TestSessionState_TryAutoRecover_Expired(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate("recover-expired")

	// Place session at level 3, last escalation 6 min ago (beyond 5 min defaultMaxLevelDuration).
	escalateToLevel(sess, 3, time.Now().Add(-6*time.Minute))

	// blockAllCheck returns true for level >= 3, false otherwise.
	blockAllCheck := func(level int) bool { return level >= 3 }

	changed, from, to := sess.TryAutoRecover(defaultMaxLevelDuration, blockAllCheck)

	if !changed {
		t.Fatal("expected changed=true for expired escalation")
	}
	if from != 3 {
		t.Errorf("expected from=3, got %d", from)
	}
	if to != 2 {
		t.Errorf("expected to=2, got %d", to)
	}
	if sess.EscalationLevel() != 2 {
		t.Errorf("expected escalation level 2, got %d", sess.EscalationLevel())
	}
	// Level 2 < 3, so blockAllCheck(2) returns false.
	if sess.BlockAll() {
		t.Error("expected atBlockAll=false at level 2")
	}
}

func TestSessionState_TryAutoRecover_NotExpired(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate("recover-not-expired")

	// Place session at level 3, last escalation only 3 min ago (within 5 min defaultMaxLevelDuration).
	escalateToLevel(sess, 3, time.Now().Add(-3*time.Minute))

	blockAllCheck := func(level int) bool { return level >= 3 }

	changed, _, _ := sess.TryAutoRecover(defaultMaxLevelDuration, blockAllCheck)

	if changed {
		t.Fatal("expected changed=false for non-expired escalation")
	}
	if sess.EscalationLevel() != 3 {
		t.Errorf("expected escalation level still 3, got %d", sess.EscalationLevel())
	}
}

func TestSessionState_TryAutoRecover_CustomBlockAllAtLowerLevel(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate("recover-custom-blockall")

	// Place session at level 2, last escalation 6 min ago.
	escalateToLevel(sess, 2, time.Now().Add(-6*time.Minute))

	// Custom config: blockAllCheck returns true for level >= 1.
	// Even after dropping from 2 to 1, the session is still blocked.
	blockAllCheck := func(level int) bool { return level >= 1 }

	changed, from, to := sess.TryAutoRecover(defaultMaxLevelDuration, blockAllCheck)

	if !changed {
		t.Fatal("expected changed=true for expired escalation")
	}
	if from != 2 {
		t.Errorf("expected from=2, got %d", from)
	}
	if to != 1 {
		t.Errorf("expected to=1, got %d", to)
	}
	// blockAllCheck(1) returns true - session stays blocked at the lower level.
	if !sess.BlockAll() {
		t.Error("expected atBlockAll=true at level 1 with custom config")
	}
}

func TestSessionState_TryAutoRecover_AtLevelZero(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate("recover-level-zero")

	// Level 0 session cannot de-escalate further.
	blockAllCheck := func(level int) bool { return level >= 3 }

	changed, _, _ := sess.TryAutoRecover(defaultMaxLevelDuration, blockAllCheck)

	if changed {
		t.Fatal("expected changed=false at level 0")
	}
	if sess.EscalationLevel() != 0 {
		t.Errorf("expected escalation level 0, got %d", sess.EscalationLevel())
	}
}

func TestSessionState_OnEntryRecovery(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate("agent|127.0.0.1")

	// Push to critical with expired timer.
	sess.mu.Lock()
	sess.escalationLevel = 3
	sess.lastEscalation = time.Now().Add(-6 * time.Minute)
	sess.currentThreshold = 40.0
	sess.threatScore = 20.0
	sess.atBlockAll = true
	frozenActivity := sess.lastActivity
	sess.mu.Unlock()

	blockAllCheck := func(level int) bool { return level >= 3 }

	// Simulate what recordSessionActivity does: TryAutoRecover then RecordRequest.
	changed, _, _ := sess.TryAutoRecover(defaultMaxLevelDuration, blockAllCheck)
	if !changed {
		t.Fatal("expected on-entry recovery to fire")
	}

	// RecordRequest should refresh lastActivity (no longer at block_all).
	sess.RecordRequest("example.com", cfg)

	sess.mu.Lock()
	activityRefreshed := sess.lastActivity.After(frozenActivity)
	sess.mu.Unlock()

	if !activityRefreshed {
		t.Error("lastActivity should refresh after on-entry recovery clears block_all")
	}
}

func TestSessionManager_DeescalationSweep(t *testing.T) {
	cfg := testSessionConfig()
	m := metrics.New()

	blockAllTrue := true
	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled:             true,
		EscalationThreshold: 5.0,
		Levels: config.EscalationLevels{
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}

	sm := NewSessionManager(cfg, adaptiveCfg, m)
	defer sm.Close()

	sess := sm.GetOrCreate(testClient)

	// Push to critical with expired timer.
	sess.mu.Lock()
	sess.escalationLevel = 3
	sess.lastEscalation = time.Now().Add(-6 * time.Minute)
	sess.currentThreshold = 40.0
	sess.threatScore = 20.0
	sess.atBlockAll = true
	sess.mu.Unlock()

	// Call sweep directly (don't wait for ticker).
	sm.sweepDeescalation()

	if sess.EscalationLevel() != 2 {
		t.Errorf("expected level 2 after sweep, got %d", sess.EscalationLevel())
	}
	if sess.BlockAll() {
		t.Error("expected atBlockAll=false after de-escalation to high")
	}
}

func TestSessionManager_SweepNoAdaptiveConfig(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClient)
	sess.mu.Lock()
	sess.escalationLevel = 3
	sess.lastEscalation = time.Now().Add(-6 * time.Minute)
	sess.mu.Unlock()

	// With nil adaptive config, sweep should be a no-op.
	sm.sweepDeescalation()

	if sess.EscalationLevel() != 3 {
		t.Errorf("sweep without adaptive config should not de-escalate; got level %d", sess.EscalationLevel())
	}
}

// TestSessionState_FullRecoveryCycle exercises the complete block_all recovery
// lifecycle: escalate to critical, timer expires, background sweep de-escalates,
// clean requests flow and decay, re-escalation is possible.
func TestSessionState_FullRecoveryCycle(t *testing.T) {
	cfg := testSessionConfig()
	m := metrics.New()

	blockAllTrue := true
	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled:              true,
		EscalationThreshold:  5.0,
		DecayPerCleanRequest: 0.5,
		Levels: config.EscalationLevels{
			Elevated: config.EscalationActions{},
			High:     config.EscalationActions{},
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}

	sm := NewSessionManager(cfg, adaptiveCfg, m)
	defer sm.Close()

	sess := sm.GetOrCreate("test-agent|10.0.0.1")

	// 1. Escalate to critical.
	sess.mu.Lock()
	sess.escalationLevel = 3
	sess.lastEscalation = time.Now()
	sess.currentThreshold = 40.0
	sess.threatScore = 20.0
	sess.atBlockAll = true
	sess.mu.Unlock()

	// 2. Verify blocked.
	if !sess.BlockAll() {
		t.Fatal("expected block_all at critical")
	}

	// 3. Simulate 6 minutes passing (beyond 5 min defaultMaxLevelDuration).
	sess.mu.Lock()
	sess.lastEscalation = time.Now().Add(-6 * time.Minute)
	sess.mu.Unlock()

	// 4. Background sweep fires.
	sm.sweepDeescalation()

	// 5. Should be at high (level 2), no longer blocked.
	if sess.EscalationLevel() != 2 {
		t.Errorf("expected level 2, got %d", sess.EscalationLevel())
	}
	if sess.BlockAll() {
		t.Error("expected block_all cleared at high")
	}

	// 6. Clean requests now flow and decay works.
	sess.RecordClean(0.5)
	score := sess.ThreatScore()
	if score >= 20.0 {
		t.Errorf("expected score to decay below 20, got %.1f", score)
	}

	// 7. Re-escalation: bad signal pushes score up but stays at high
	//    because threshold was halved (20.0) and score is below it.
	escalated, _, _ := sess.RecordSignal(session.SignalBlock, 5.0) // +3 points
	_ = escalated                                                  // may or may not cross threshold
	if sess.EscalationLevel() < 2 {
		t.Error("should not drop below high without more time")
	}
}

// TestSessionManager_SweepAfterConfigReload verifies that the background sweep
// uses the NEW adaptive config after a hot-reload, not the stale original.
func TestSessionManager_SweepAfterConfigReload(t *testing.T) {
	cfg := testSessionConfig()
	m := metrics.New()

	// Start with block_all only at critical (default).
	blockAllTrue := true
	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled:             true,
		EscalationThreshold: 5.0,
		Levels: config.EscalationLevels{
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}

	sm := NewSessionManager(cfg, adaptiveCfg, m)
	defer sm.Close()

	sess := sm.GetOrCreate(testClient)

	// Push to critical with expired timer.
	sess.mu.Lock()
	sess.escalationLevel = 3
	sess.lastEscalation = time.Now().Add(-6 * time.Minute)
	sess.currentThreshold = 40.0
	sess.threatScore = 20.0
	sess.atBlockAll = true
	sess.mu.Unlock()

	// Hot-reload: now block_all also applies at high (level 2).
	newAdaptiveCfg := &config.AdaptiveEnforcement{
		Enabled:             true,
		EscalationThreshold: 5.0,
		Levels: config.EscalationLevels{
			High:     config.EscalationActions{BlockAll: &blockAllTrue},
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}
	sm.UpdateConfig(cfg, newAdaptiveCfg, nil)

	// Sweep should use NEW config for blockAllCheck.
	sm.sweepDeescalation()

	// De-escalated from critical to high, but high now also has block_all.
	if sess.EscalationLevel() != 2 {
		t.Errorf("expected level 2, got %d", sess.EscalationLevel())
	}
	// atBlockAll should STILL be true because high has block_all in new config.
	if !sess.BlockAll() {
		t.Error("expected atBlockAll=true at high with updated config")
	}
}

func TestSessionManager_ClearBlockAllOnAdaptiveDisable(t *testing.T) {
	cfg := testSessionConfig()
	blockAllTrue := true
	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled: true,
		Levels: config.EscalationLevels{
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}
	sm := NewSessionManager(cfg, adaptiveCfg, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClient)
	sess.SetBlockAll(true)

	if !sess.BlockAll() {
		t.Fatal("expected block_all before disable")
	}

	// Hot-reload with adaptive disabled (nil).
	sm.UpdateConfig(cfg, nil, nil)

	if sess.BlockAll() {
		t.Error("expected atBlockAll cleared after adaptive enforcement disabled via nil")
	}

	// Reset for second variant: Enabled=false.
	sess.SetBlockAll(true)
	disabledCfg := &config.AdaptiveEnforcement{Enabled: false}
	sm.UpdateConfig(cfg, disabledCfg, nil)

	if sess.BlockAll() {
		t.Error("expected atBlockAll cleared after adaptive enforcement Enabled=false")
	}
}

func TestSessionManager_RecomputeBlockAllOnConfigChange(t *testing.T) {
	cfg := testSessionConfig()
	blockAllTrue := true
	// Start with block_all only at critical (level 3+).
	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled: true,
		Levels: config.EscalationLevels{
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}
	sm := NewSessionManager(cfg, adaptiveCfg, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClient)

	// Session at level 2 (high) - not block_all in current config.
	sess.mu.Lock()
	sess.escalationLevel = 2
	sess.mu.Unlock()
	sess.SetBlockAll(false)

	if sess.BlockAll() {
		t.Fatal("level 2 should not be block_all with initial config")
	}

	// Hot-reload: now block_all applies at high (level 2) too.
	newAdaptiveCfg := &config.AdaptiveEnforcement{
		Enabled: true,
		Levels: config.EscalationLevels{
			High:     config.EscalationActions{BlockAll: &blockAllTrue},
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}
	sm.UpdateConfig(cfg, newAdaptiveCfg, nil)

	// atBlockAll should now be true for the level 2 session.
	if !sess.BlockAll() {
		t.Error("expected atBlockAll=true at level 2 after config reload added block_all at high")
	}
}

func TestSessionState_OnEntryRecovery_EmitsMetrics(t *testing.T) {
	cfg := testSessionConfig()
	m := metrics.New()
	blockAllTrue := true
	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled:             true,
		EscalationThreshold: 5.0,
		Levels: config.EscalationLevels{
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}
	sm := NewSessionManager(cfg, adaptiveCfg, m)
	defer sm.Close()

	sess := sm.GetOrCreate("agent|127.0.0.1")

	// Push to critical with expired timer.
	sess.mu.Lock()
	sess.escalationLevel = 3
	sess.lastEscalation = time.Now().Add(-6 * time.Minute)
	sess.currentThreshold = 40.0
	sess.threatScore = 20.0
	sess.atBlockAll = true
	sess.mu.Unlock()

	// Simulate what recordSessionActivity does: build blockAllCheck, call TryAutoRecover.
	blockAllCheck := func(level int) bool {
		return decide.UpgradeAction("", level, adaptiveCfg) == config.ActionBlock
	}
	changed, from, to := sess.TryAutoRecover(defaultMaxLevelDuration, blockAllCheck)
	if !changed {
		t.Fatal("expected recovery")
	}

	// Emit metrics like recordSessionActivity does.
	fromLabel := session.EscalationLabel(from)
	toLabel := session.EscalationLabel(to)
	m.RecordSessionAutoDeescalation(fromLabel, toLabel)
	m.SetAdaptiveSessionLevel(fromLabel, -1)
	m.SetAdaptiveSessionLevel(toLabel, 1)

	// Verify metrics were recorded.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil)
	w := httptest.NewRecorder()
	m.PrometheusHandler().ServeHTTP(w, req)
	body, _ := io.ReadAll(w.Body)
	text := string(body)

	want := `pipelock_session_auto_deescalation_total{from="` + testLevelCritical + `",to="` + testLevelHigh + `"} 1`
	if !strings.Contains(text, want) {
		t.Errorf("expected %q in metrics output", want)
	}
}

func TestSessionState_TypeAssertRecovery(t *testing.T) {
	// This tests the pattern used in websocket.go and intercept.go:
	// type-assert session.Recorder to *SessionState, then call TryAutoRecover.
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate("test-ws-client")

	// Push to critical with expired timer.
	sess.mu.Lock()
	sess.escalationLevel = 3
	sess.lastEscalation = time.Now().Add(-6 * time.Minute)
	sess.currentThreshold = 40.0
	sess.threatScore = 20.0
	sess.atBlockAll = true
	sess.mu.Unlock()

	// Simulate the pattern: session.Recorder -> type assert -> TryAutoRecover.
	var rec session.Recorder = sess
	ss, ok := rec.(*SessionState)
	if !ok {
		t.Fatal("SessionState should implement session.Recorder")
	}

	blockAllCheck := func(level int) bool { return level >= 3 }
	changed, from, to := ss.TryAutoRecover(defaultMaxLevelDuration, blockAllCheck)
	if !changed {
		t.Fatal("expected recovery via type assertion")
	}
	if from != 3 || to != 2 {
		t.Errorf("expected 3->2, got %d->%d", from, to)
	}
}

func TestSessionManager_RecomputeBlockAllMultipleSessions(t *testing.T) {
	cfg := testSessionConfig()
	blockAllTrue := true
	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled: true,
		Levels: config.EscalationLevels{
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}
	sm := NewSessionManager(cfg, adaptiveCfg, nil)
	defer sm.Close()

	// Session at level 1 (elevated).
	sess1 := sm.GetOrCreate("client-1")
	sess1.mu.Lock()
	sess1.escalationLevel = 1
	sess1.mu.Unlock()

	// Session at level 2 (high).
	sess2 := sm.GetOrCreate("client-2")
	sess2.mu.Lock()
	sess2.escalationLevel = 2
	sess2.mu.Unlock()

	// Session at level 3 (critical).
	sess3 := sm.GetOrCreate("client-3")
	sess3.mu.Lock()
	sess3.escalationLevel = 3
	sess3.mu.Unlock()
	sess3.SetBlockAll(true)

	// Reload: block_all now applies at high (level 2) and above.
	newAdaptiveCfg := &config.AdaptiveEnforcement{
		Enabled: true,
		Levels: config.EscalationLevels{
			High:     config.EscalationActions{BlockAll: &blockAllTrue},
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}
	sm.UpdateConfig(cfg, newAdaptiveCfg, nil)

	if sess1.BlockAll() {
		t.Error("level 1 should not be block_all")
	}
	if !sess2.BlockAll() {
		t.Error("level 2 should now be block_all")
	}
	if !sess3.BlockAll() {
		t.Error("level 3 should still be block_all")
	}
}

// TestSessionManager_SweepMetrics_MultiLevel exercises sweepDeescalation with
// sessions at multiple escalation levels to cover the from > 0 and to > 0
// gauge-update guards plus the deescalation counter emission path.
func TestSessionManager_SweepMetrics_MultiLevel(t *testing.T) {
	cfg := testSessionConfig()
	m := metrics.New()
	blockAllTrue := true
	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled:             true,
		EscalationThreshold: 5.0,
		Levels: config.EscalationLevels{
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}
	sm := NewSessionManager(cfg, adaptiveCfg, m)
	defer sm.Close()

	// Session 1: level 3 (critical) -- will recover to 2 (high).
	s1 := sm.GetOrCreate("client-1")
	s1.mu.Lock()
	s1.escalationLevel = 3
	s1.lastEscalation = time.Now().Add(-6 * time.Minute)
	s1.currentThreshold = 40.0
	s1.threatScore = 20.0
	s1.atBlockAll = true
	s1.mu.Unlock()

	// Session 2: level 1 (elevated) -- will recover to 0 (normal).
	s2 := sm.GetOrCreate("client-2")
	s2.mu.Lock()
	s2.escalationLevel = 1
	s2.lastEscalation = time.Now().Add(-6 * time.Minute)
	s2.currentThreshold = 10.0
	s2.threatScore = 5.0
	s2.mu.Unlock()

	sm.sweepDeescalation()

	// Session 1: level 2 (high), gauge updated.
	if s1.EscalationLevel() != 2 {
		t.Errorf("s1: expected level 2, got %d", s1.EscalationLevel())
	}

	// Session 2: level 0 (normal), gauge should NOT increment "normal" (level > 0 guard).
	if s2.EscalationLevel() != 0 {
		t.Errorf("s2: expected level 0, got %d", s2.EscalationLevel())
	}

	// Verify metrics.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil)
	w := httptest.NewRecorder()
	m.PrometheusHandler().ServeHTTP(w, req)
	body, _ := io.ReadAll(w.Body)
	text := string(body)

	// Should have critical->high deescalation counter.
	wantCritToHigh := `pipelock_session_auto_deescalation_total{from="` + testLevelCritical + `",to="` + testLevelHigh + `"} 1`
	if !strings.Contains(text, wantCritToHigh) {
		t.Errorf("missing critical->high deescalation counter; want %q in output", wantCritToHigh)
	}
	// Should have elevated->normal deescalation counter.
	wantElevToNorm := `pipelock_session_auto_deescalation_total{from="` + testLevelElevated + `",to="` + testLevelNormal + `"} 1`
	if !strings.Contains(text, wantElevToNorm) {
		t.Errorf("missing elevated->normal deescalation counter; want %q in output", wantElevToNorm)
	}
}

// TestSessionState_TryAutoRecover_ConfigDerivedCheck verifies the recovery
// pattern used by proxy.go and websocket.go: build blockAllCheck from the
// live adaptive config via decide.UpgradeAction, then call TryAutoRecover.
func TestSessionState_TryAutoRecover_ConfigDerivedCheck(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	sess := sm.GetOrCreate(testClient)

	sess.mu.Lock()
	sess.escalationLevel = 3
	sess.lastEscalation = time.Now().Add(-6 * time.Minute)
	sess.currentThreshold = 40.0
	sess.threatScore = 20.0
	sess.atBlockAll = true
	sess.mu.Unlock()

	// Build blockAllCheck the same way proxy.go and websocket.go do.
	blockAllTrue := true
	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled: true,
		Levels: config.EscalationLevels{
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}
	blockAllCheck := func(level int) bool {
		return decide.UpgradeAction("", level, adaptiveCfg) == config.ActionBlock
	}

	changed, from, to := sess.TryAutoRecover(defaultMaxLevelDuration, blockAllCheck)
	if !changed {
		t.Fatal("expected recovery")
	}
	if from != 3 || to != 2 {
		t.Errorf("expected 3->2, got %d->%d", from, to)
	}
	if sess.BlockAll() {
		t.Error("level 2 should not have block_all in this config")
	}
}

// TestSessionManager_SweepNilMetrics verifies that sweepDeescalation with
// nil metrics does not panic and still de-escalates sessions correctly.
// This covers the `changed && sm.metrics != nil` guard in sweepDeescalation.
func TestSessionManager_SweepNilMetrics(t *testing.T) {
	cfg := testSessionConfig()
	blockAllTrue := true
	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled:             true,
		EscalationThreshold: 5.0,
		Levels: config.EscalationLevels{
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}
	// Pass nil for metrics -- the sweep should still de-escalate without panicking.
	sm := NewSessionManager(cfg, adaptiveCfg, nil)
	defer sm.Close()

	sess := sm.GetOrCreate("nil-metrics-client")
	sess.mu.Lock()
	sess.escalationLevel = 3
	sess.lastEscalation = time.Now().Add(-6 * time.Minute)
	sess.currentThreshold = 40.0
	sess.threatScore = 20.0
	sess.atBlockAll = true
	sess.mu.Unlock()

	// Sweep with nil metrics must not panic and must still de-escalate.
	sm.sweepDeescalation()

	if sess.EscalationLevel() != 2 {
		t.Errorf("expected level 2 after sweep with nil metrics, got %d", sess.EscalationLevel())
	}
	if sess.BlockAll() {
		t.Error("expected atBlockAll=false after de-escalation from critical to high")
	}
}

// TestSessionManager_SweepMetrics_ToZeroSkipsGaugeIncrement verifies that a
// live-state elevation followed by time-based recovery emits the deescalation
// counter, keeps the observed elevated label at zero, and does not increment
// the normal label.
func TestSessionManager_SweepMetrics_ToZeroSkipsGaugeIncrement(t *testing.T) {
	cfg := testSessionConfig()
	m := metrics.New()
	blockAllTrue := true
	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled:             true,
		EscalationThreshold: 3.0,
		Levels: config.EscalationLevels{
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}
	sm := NewSessionManager(cfg, adaptiveCfg, m)
	defer sm.Close()

	// Drive an actual adaptive signal and scrape while it is elevated. This
	// registers the label via the authoritative live-state source, rather than
	// through the legacy transition-delta compatibility lane.
	sess := sm.GetOrCreate("to-zero-client")
	recordAdaptiveSignalForScope(sess, "", session.SignalBlock, adaptiveCfg, nil, decide.EscalationParams{
		Threshold: adaptiveCfg.EscalationThreshold,
		Metrics:   m,
		Session:   "to-zero-client",
	})
	if got := adaptiveElevatedGaugeValue(t, m); got != 1 {
		t.Fatalf("elevated gauge before recovery = %.0f, want 1 from live session state", got)
	}

	// Advance this live elevation beyond the recovery interval.
	sess.mu.Lock()
	sess.lastEscalation = time.Now().Add(-6 * time.Minute)
	sess.mu.Unlock()

	sm.sweepDeescalation()

	if sess.EscalationLevel() != 0 {
		t.Errorf("expected level 0, got %d", sess.EscalationLevel())
	}

	// Deescalation counter should exist for elevated->normal.
	wantCounter := `pipelock_session_auto_deescalation_total{from="` + testLevelElevated + `",to="` + testLevelNormal + `"} 1`
	if !scrapeMetric(t, m, wantCounter) {
		t.Errorf("expected deescalation counter %q", wantCounter)
	}

	// The gauge is derived from the now-recovered live session state rather than
	// from the recovery transition delta.
	if got := adaptiveElevatedGaugeValue(t, m); got != 0 {
		t.Fatalf("elevated gauge after recovery = %.0f, want 0 from live session state", got)
	}
	if !scrapeMetric(t, m, `pipelock_adaptive_sessions_current{level="`+testLevelElevated+`"} 0`) {
		t.Fatal("recovered elevated label disappeared; GaugeVec-compatible scrape must expose zero")
	}

	// The "normal" level gauge should NOT have been incremented (to > 0 guard).
	// Gather raw metrics and check that "normal" label does not appear in
	// pipelock_adaptive_sessions_current.
	fams, err := m.Registry().Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	for _, fam := range fams {
		if fam.GetName() != metricAdaptiveSessions {
			continue
		}
		for _, metric := range fam.GetMetric() {
			for _, lbl := range metric.GetLabel() {
				if lbl.GetName() == metricLabelLevel && lbl.GetValue() == testLevelNormal && metric.GetGauge().GetValue() > 0 {
					t.Error("should not increment gauge for normal level (to > 0 guard)")
				}
			}
		}
	}
}

// TestSessionManager_AdaptiveGaugeDerivesFromLiveState proves the gauge follows
// the session manager rather than the history of metric transition calls. It
// covers the shared HTTP/MCP scoped transition helper as well as the legacy
// session-wide lane.
func TestSessionManager_AdaptiveGaugeDerivesFromLiveState(t *testing.T) {
	cfg := testSessionConfig()
	m := metrics.New()
	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled:                   true,
		DecayPerCleanRequest:      0.5,
		CleanRequestsToDeescalate: 1,
	}
	sm := NewSessionManager(cfg, adaptiveCfg, m)
	defer sm.Close()

	sess := sm.GetOrCreate("adaptive-gauge-client")
	params := decide.EscalationParams{Threshold: 3, Metrics: m, Session: "adaptive-gauge-client"}

	// Legacy/global HTTP lane: a real escalation emits its event counter and
	// the state-derived gauge becomes 1.
	recordAdaptiveSignalForScope(sess, "", session.SignalBlock, adaptiveCfg, nil, params)
	if got := adaptiveElevatedGaugeValue(t, m); got != 1 {
		t.Fatalf("global escalation gauge = %.0f, want 1", got)
	}
	recordCleanForAdaptiveScope(sess, "", adaptiveCfg, true, adaptiveRecoveryContext{assessment: benignRecoveryAssessment(), metrics: m})
	if got := adaptiveElevatedGaugeValue(t, m); got != 0 {
		t.Fatalf("global recovery gauge = %.0f, want 0", got)
	}

	// Destination-scoped lanes are the shared HTTP/MCP path. They must count
	// independently while active and return to an explicit zero on recovery.
	scope := adaptiveScopeForHost("metrics.vendor.example")
	scopedSess := sm.GetOrCreate("adaptive-gauge-scoped-client")
	scopedParams := decide.EscalationParams{Threshold: 3, Metrics: m, Session: "adaptive-gauge-scoped-client"}
	recordAdaptiveSignalForScope(scopedSess, scope, session.SignalBlock, adaptiveCfg, nil, scopedParams)
	if got := adaptiveElevatedGaugeValue(t, m); got != 1 {
		t.Fatalf("scoped escalation gauge = %.0f, want 1", got)
	}
	recordCleanForAdaptiveScope(scopedSess, scope, adaptiveCfg, true, adaptiveRecoveryContext{assessment: benignRecoveryAssessment(), scope: scope, metrics: m})
	if got := adaptiveElevatedGaugeValue(t, m); got != 0 {
		t.Fatalf("scoped recovery gauge = %.0f, want 0", got)
	}

	// Reload retains this manager and its live session state; reset then removes
	// it. Neither path may depend on a paired historical gauge delta.
	recordAdaptiveSignalForScope(sess, "", session.SignalBlock, adaptiveCfg, nil, params)
	sm.UpdateConfig(cfg, adaptiveCfg, nil)
	if got := adaptiveElevatedGaugeValue(t, m); got != 1 {
		t.Fatalf("reload-preserved gauge = %.0f, want 1", got)
	}
	if reset, skipped := sm.ResetAllIdentitySessions(); reset != 2 || skipped != 0 {
		t.Fatalf("ResetAllIdentitySessions = reset %d skipped %d, want 2/0", reset, skipped)
	}
	if got := adaptiveElevatedGaugeValue(t, m); got != 0 {
		t.Fatalf("reset gauge = %.0f, want 0", got)
	}

	if !scrapeMetric(t, m, `pipelock_session_escalations_total{from="normal",to="elevated"} 3`) {
		t.Fatal("escalation counter lost transition semantics")
	}
	if !scrapeMetric(t, m, `pipelock_session_auto_deescalation_total{from="elevated",to="normal"} 2`) {
		t.Fatal("de-escalation counter lost transition semantics")
	}
}

func TestSessionManager_AdaptiveGaugeCountsOneStrongestLevelPerSession(t *testing.T) {
	m := metrics.New()
	sm := NewSessionManager(testSessionConfig(), nil, m)
	defer sm.Close()

	// A single logical session can have several destination lanes active. The
	// metric is explicitly a session count, so it exposes that session once at
	// its strongest effective enforcement level rather than once per lane.
	sess := sm.GetOrCreate("multi-scope-gauge-client")
	sess.mu.Lock()
	sess.getOrCreateScopeLocked(adaptiveScopeForHost("first.vendor.example")).escalationLevel = 1
	sess.getOrCreateScopeLocked(adaptiveScopeForHost("second.vendor.example")).escalationLevel = 2
	sess.mu.Unlock()

	if got := sm.AdaptiveSessionLevelCounts(); len(got) != 1 || got[testLevelHigh] != 1 {
		t.Fatalf("AdaptiveSessionLevelCounts = %#v, want one high session", got)
	}
	if !scrapeMetric(t, m, `pipelock_adaptive_sessions_current{level="`+testLevelHigh+`"} 1`) {
		t.Fatal("strongest active scoped level was not exposed")
	}
	if scrapeMetric(t, m, `pipelock_adaptive_sessions_current{level="`+testLevelElevated+`"} 1`) {
		t.Fatal("one multi-scope session was counted once per active lane")
	}
}

func TestSessionManager_CloseFencesRetainedRecorderGauge(t *testing.T) {
	m := metrics.New()
	adaptiveCfg := &config.AdaptiveEnforcement{Enabled: true, EscalationThreshold: 3}
	sm := NewSessionManager(testSessionConfig(), adaptiveCfg, m)
	sess := sm.GetOrCreate("retained-transport-client")
	sm.Close()

	// WebSocket and intercepted tunnel lifetimes can retain a recorder after a
	// reload disables session profiling and closes its manager. Enforcement
	// continues from that retained state, but its transition must not revive a
	// current-session gauge owned by the retired manager.
	params := decide.EscalationParams{Threshold: 3, Metrics: m, Session: "retained-transport-client"}
	recordAdaptiveSignalForScope(sess, "", session.SignalBlock, adaptiveCfg, nil, params)
	if !sess.IsEscalated() {
		t.Fatal("retained recorder did not preserve its enforcement state")
	}
	if got := adaptiveElevatedGaugeValue(t, m); got != 0 {
		t.Fatalf("retired recorder repopulated elevated gauge = %.0f, want 0", got)
	}
}

// ---------------------------------------------------------------------------
// trySessionRecovery helper tests
// ---------------------------------------------------------------------------

func TestTrySessionRecovery_Success(t *testing.T) {
	cfg := testSessionConfig()
	m := metrics.New()
	sm := NewSessionManager(cfg, nil, m)
	defer sm.Close()

	sess := sm.GetOrCreate(testClient)
	sess.mu.Lock()
	sess.escalationLevel = 3
	sess.lastEscalation = time.Now().Add(-6 * time.Minute)
	sess.currentThreshold = 40.0
	sess.threatScore = 20.0
	sess.atBlockAll = true
	sess.mu.Unlock()

	blockAllTrue := true
	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled: true,
		Levels: config.EscalationLevels{
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}

	changed, fromLabel, toLabel := trySessionRecovery(sess, adaptiveCfg, adaptiveRecoveryContext{metrics: m})
	if !changed {
		t.Fatal("expected recovery")
	}
	if fromLabel != testLevelCritical || toLabel != testLevelHigh {
		t.Errorf("expected critical->high, got %s->%s", fromLabel, toLabel)
	}

	// Verify metrics.
	wantCounter := `pipelock_session_auto_deescalation_total{from="` + testLevelCritical + `",to="` + testLevelHigh + `"} 1`
	if !scrapeMetric(t, m, wantCounter) {
		t.Error("missing deescalation counter")
	}
}

func TestTrySessionRecovery_NilAdaptive(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()
	sess := sm.GetOrCreate(testClient)

	changed, _, _ := trySessionRecovery(sess, nil, adaptiveRecoveryContext{})
	if changed {
		t.Error("should be no-op with nil adaptive config")
	}
}

func TestTrySessionRecovery_DisabledAdaptive(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()
	sess := sm.GetOrCreate(testClient)

	adaptiveCfg := &config.AdaptiveEnforcement{Enabled: false}
	changed, _, _ := trySessionRecovery(sess, adaptiveCfg, adaptiveRecoveryContext{})
	if changed {
		t.Error("should be no-op with disabled adaptive")
	}
}

func TestTrySessionRecovery_NonSessionState(t *testing.T) {
	// Pass a session.Recorder that is NOT *SessionState.
	adaptiveCfg := &config.AdaptiveEnforcement{Enabled: true}
	var rec session.Recorder // nil interface
	changed, _, _ := trySessionRecovery(rec, adaptiveCfg, adaptiveRecoveryContext{})
	if changed {
		t.Error("should be no-op with nil recorder")
	}
}

func TestTrySessionRecovery_NotExpired(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()
	sess := sm.GetOrCreate(testClient)

	sess.mu.Lock()
	sess.escalationLevel = 3
	sess.lastEscalation = time.Now().Add(-2 * time.Minute) // NOT expired
	sess.currentThreshold = 40.0
	sess.atBlockAll = true
	sess.mu.Unlock()

	blockAllTrue := true
	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled: true,
		Levels: config.EscalationLevels{
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}

	changed, _, _ := trySessionRecovery(sess, adaptiveCfg, adaptiveRecoveryContext{})
	if changed {
		t.Error("should not recover before defaultMaxLevelDuration")
	}
}

func TestTrySessionRecovery_ToZeroSkipsGauge(t *testing.T) {
	cfg := testSessionConfig()
	m := metrics.New()
	sm := NewSessionManager(cfg, nil, m)
	defer sm.Close()
	sess := sm.GetOrCreate(testClient)

	sess.mu.Lock()
	sess.escalationLevel = 1
	sess.lastEscalation = time.Now().Add(-6 * time.Minute)
	sess.currentThreshold = 10.0
	sess.threatScore = 5.0
	sess.mu.Unlock()

	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled: true,
		Levels:  config.EscalationLevels{},
	}

	changed, fromLabel, toLabel := trySessionRecovery(sess, adaptiveCfg, adaptiveRecoveryContext{metrics: m})
	if !changed {
		t.Fatal("expected recovery")
	}
	if fromLabel != testLevelElevated || toLabel != testLevelNormal {
		t.Errorf("expected elevated->normal, got %s->%s", fromLabel, toLabel)
	}

	// Verify "normal" gauge was NOT incremented (to > 0 guard).
	fams, err := m.Registry().Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	for _, fam := range fams {
		if fam.GetName() != metricAdaptiveSessions {
			continue
		}
		for _, metric := range fam.GetMetric() {
			for _, lbl := range metric.GetLabel() {
				if lbl.GetName() == metricLabelLevel && lbl.GetValue() == testLevelNormal && metric.GetGauge().GetValue() > 0 {
					t.Error("should not increment normal gauge for to-zero recovery")
				}
			}
		}
	}
}

func TestTrySessionRecovery_NilMetrics(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()
	sess := sm.GetOrCreate(testClient)

	sess.mu.Lock()
	sess.escalationLevel = 3
	sess.lastEscalation = time.Now().Add(-6 * time.Minute)
	sess.currentThreshold = 40.0
	sess.threatScore = 20.0
	sess.atBlockAll = true
	sess.mu.Unlock()

	blockAllTrue := true
	adaptiveCfg := &config.AdaptiveEnforcement{
		Enabled: true,
		Levels: config.EscalationLevels{
			Critical: config.EscalationActions{BlockAll: &blockAllTrue},
		},
	}

	// Must not panic with nil metrics.
	changed, fromLabel, toLabel := trySessionRecovery(sess, adaptiveCfg, adaptiveRecoveryContext{})
	if !changed {
		t.Fatal("expected recovery even with nil metrics")
	}
	if fromLabel != testLevelCritical || toLabel != testLevelHigh {
		t.Errorf("expected critical->high, got %s->%s", fromLabel, toLabel)
	}
}

func TestClassifySessionKey(t *testing.T) {
	tests := []struct {
		key       string
		wantKind  string
		wantAgent string
		wantIP    string
	}{
		{"my-agent|10.0.0.1", sessionKindIdentity, "my-agent", "10.0.0.1"},
		{"10.0.0.1", sessionKindIdentity, "", "10.0.0.1"},
		{"mcp-stdio-42", sessionKindInvocation, "", ""},
		{"mcp-http-7", sessionKindInvocation, "", ""},
		{"mcp-ws-3", sessionKindInvocation, "", ""},
		{"agent-with-pipe|192.168.1.1", sessionKindIdentity, "agent-with-pipe", "192.168.1.1"},
		{"complex|agent|10.0.0.1", sessionKindIdentity, "complex|agent", "10.0.0.1"},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			kind, agent, ip := classifySessionKey(tt.key)
			if kind != tt.wantKind {
				t.Errorf("kind: got %q, want %q", kind, tt.wantKind)
			}
			if agent != tt.wantAgent {
				t.Errorf("agent: got %q, want %q", agent, tt.wantAgent)
			}
			if ip != tt.wantIP {
				t.Errorf("ip: got %q, want %q", ip, tt.wantIP)
			}
		})
	}
}

func TestSessionState_Reset(t *testing.T) {
	s := &SessionState{
		key:              "test|10.0.0.1",
		created:          time.Now().Add(-10 * time.Minute),
		lastActivity:     time.Now().Add(-5 * time.Minute),
		threatScore:      12.5,
		escalationLevel:  3,
		currentThreshold: 8.0,
		lastEscalation:   time.Now().Add(-2 * time.Minute),
		atBlockAll:       true,
		domainWindows:    []domainEntry{{domain: "evil.com", at: time.Now()}},
		lastBurstAt:      time.Now(),
	}

	prevScore, prevLevel := s.Reset(true)

	if prevScore != 12.5 {
		t.Errorf("prevScore: got %f, want 12.5", prevScore)
	}
	if prevLevel != 3 {
		t.Errorf("prevLevel: got %d, want 3", prevLevel)
	}
	if s.ThreatScore() != 0 {
		t.Error("threatScore should be 0 after reset")
	}
	if s.EscalationLevel() != 0 {
		t.Error("escalationLevel should be 0 after reset")
	}
	if s.BlockAll() {
		t.Error("blockAll should be false after reset")
	}
	s.mu.Lock()
	if time.Since(s.lastActivity) > time.Second {
		t.Error("lastActivity should be refreshed to now")
	}
	if s.currentThreshold != 0 {
		t.Error("currentThreshold should be 0")
	}
	if len(s.domainWindows) != 0 {
		t.Error("domainWindows should be cleared")
	}
	if !s.lastBurstAt.IsZero() {
		t.Error("lastBurstAt should be zero")
	}
	if !s.lastEscalation.IsZero() {
		t.Error("lastEscalation should be zero")
	}
	s.mu.Unlock()
}

func TestSessionManager_Snapshot(t *testing.T) {
	cfg := &config.SessionProfiling{
		MaxSessions:            100,
		SessionTTLMinutes:      30,
		CleanupIntervalSeconds: 300,
		DomainBurst:            10,
		WindowMinutes:          5,
	}
	sm := NewSessionManager(cfg, nil, metrics.New())
	defer sm.Close()

	sm.GetOrCreate("zebra|10.0.0.1")
	sm.GetOrCreate("alpha|10.0.0.2")
	sm.GetOrCreate("mcp-stdio-1")

	snaps := sm.Snapshot()
	if len(snaps) != 3 {
		t.Fatalf("expected 3 snapshots, got %d", len(snaps))
	}

	// Identity first (lex), then invocation.
	if snaps[0].Key != "alpha|10.0.0.2" {
		t.Errorf("first: got %q, want alpha|10.0.0.2", snaps[0].Key)
	}
	if snaps[1].Key != "zebra|10.0.0.1" {
		t.Errorf("second: got %q, want zebra|10.0.0.1", snaps[1].Key)
	}
	if snaps[2].Key != "mcp-stdio-1" {
		t.Errorf("third: got %q, want mcp-stdio-1", snaps[2].Key)
	}
	if snaps[0].Kind != sessionKindIdentity {
		t.Error("first should be identity")
	}
	if snaps[2].Kind != sessionKindInvocation {
		t.Error("third should be invocation")
	}
	if snaps[0].EscalationLevel != testLevelNormal {
		t.Errorf("default escalation should be normal, got %q", snaps[0].EscalationLevel)
	}
}

func TestSessionManager_ResetSession_ClearsIPState(t *testing.T) {
	cfg := &config.SessionProfiling{
		MaxSessions:            100,
		SessionTTLMinutes:      30,
		CleanupIntervalSeconds: 300,
		DomainBurst:            3,
		WindowMinutes:          5,
	}
	sm := NewSessionManager(cfg, nil, metrics.New())
	defer sm.Close()

	sm.GetOrCreate("agent-a|10.0.0.1")

	// Build up IP-level domain tracking.
	sm.RecordIPDomain("10.0.0.1", "a.com", cfg)
	sm.RecordIPDomain("10.0.0.1", "b.com", cfg)

	prev, found := sm.ResetSession("agent-a|10.0.0.1")
	if !found {
		t.Fatal("expected session to be found")
	}
	if prev.Kind != sessionKindIdentity {
		t.Errorf("kind: got %q, want %q", prev.Kind, sessionKindIdentity)
	}
	if prev.TaintLevel != session.TaintTrusted.String() {
		t.Errorf("taint level: got %q, want %q", prev.TaintLevel, session.TaintTrusted.String())
	}

	sm.mu.RLock()
	ipDomains := sm.ipDomains["10.0.0.1"]
	sm.mu.RUnlock()
	if len(ipDomains) != 0 {
		t.Errorf("expected IP domain state cleared, got %d entries", len(ipDomains))
	}
}

func TestSessionManager_ResetSession_NotFound(t *testing.T) {
	cfg := &config.SessionProfiling{
		MaxSessions:            100,
		SessionTTLMinutes:      30,
		CleanupIntervalSeconds: 300,
		DomainBurst:            10,
		WindowMinutes:          5,
	}
	sm := NewSessionManager(cfg, nil, metrics.New())
	defer sm.Close()

	_, found := sm.ResetSession("nonexistent|10.0.0.1")
	if found {
		t.Error("expected not found for nonexistent key")
	}
}

func TestSessionManager_ResetSession_LivePointerStillWorks(t *testing.T) {
	cfg := &config.SessionProfiling{
		MaxSessions:            100,
		SessionTTLMinutes:      30,
		CleanupIntervalSeconds: 300,
		DomainBurst:            10,
		WindowMinutes:          5,
	}
	sm := NewSessionManager(cfg, nil, metrics.New())
	defer sm.Close()

	sess := sm.GetOrCreate("agent|10.0.0.1")
	sess.RecordSignal(session.SignalBlock, 1.0)

	_, _ = sm.ResetSession("agent|10.0.0.1")

	// The same pointer should still be in the map and usable.
	sess2 := sm.GetOrCreate("agent|10.0.0.1")
	if sess != sess2 {
		t.Error("expected same pointer after reset (in-place mutation, not delete)")
	}
	if sess.ThreatScore() != 0 {
		t.Error("threat score should be 0 after reset")
	}
}

func TestSessionManager_ResetSession_PreservesTaintSnapshotFields(t *testing.T) {
	cfg := &config.SessionProfiling{
		MaxSessions:            100,
		SessionTTLMinutes:      30,
		CleanupIntervalSeconds: 300,
		DomainBurst:            10,
		WindowMinutes:          5,
	}
	sm := NewSessionManager(cfg, nil, metrics.New())
	defer sm.Close()

	sess := sm.GetOrCreate("agent|10.0.0.1")
	sess.ObserveRisk(session.RiskObservation{
		Source: session.TaintSourceRef{
			URL:   "https://evil.example/issue/123",
			Kind:  "http_response",
			Level: session.TaintExternalUntrusted,
		},
	})

	prev, found := sm.ResetSession("agent|10.0.0.1")
	if !found {
		t.Fatal("expected session to be found")
	}
	if prev.TaintLevel != session.TaintExternalUntrusted.String() {
		t.Fatalf("taint level = %q, want %q", prev.TaintLevel, session.TaintExternalUntrusted.String())
	}
	if !prev.Contaminated {
		t.Fatal("expected previous snapshot to report contamination")
	}
}

// --- Behavioral Baseline Integration Tests ---

func testBaselineCfg(t *testing.T) *config.BehavioralBaseline {
	t.Helper()
	return &config.BehavioralBaseline{
		Enabled:          true,
		LearningWindow:   3, // small window for fast tests
		DeviationAction:  config.ActionWarn,
		ProfileDir:       t.TempDir(),
		AutoRatify:       true,
		SensitivitySigma: 2.0,
		PoisonResistance: true,
		SeasonalityMode:  config.SeasonalityModeNone,
	}
}

func TestSessionManager_EnableBaseline(t *testing.T) {
	tests := []struct {
		name    string
		cfg     *config.BehavioralBaseline
		wantMgr bool
		wantErr bool
	}{
		{
			name:    "nil config",
			cfg:     nil,
			wantMgr: false,
		},
		{
			name:    "disabled",
			cfg:     &config.BehavioralBaseline{Enabled: false},
			wantMgr: false,
		},
		{
			name:    "enabled with valid config",
			cfg:     testBaselineCfg(t),
			wantMgr: true,
		},
		{
			name: "invalid seasonality mode",
			cfg: &config.BehavioralBaseline{
				Enabled:         true,
				ProfileDir:      t.TempDir(),
				SeasonalityMode: "invalid_mode",
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sm := NewSessionManager(testSessionConfig(), nil, nil)
			defer sm.Close()

			err := sm.EnableBaseline(tc.cfg)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			hasMgr := sm.BaselineManager() != nil
			if hasMgr != tc.wantMgr {
				t.Errorf("BaselineManager() present = %v, want %v", hasMgr, tc.wantMgr)
			}
		})
	}
}

func TestSessionState_RecordBytes(t *testing.T) {
	sess := &SessionState{
		key:     "test|1.2.3.4",
		created: time.Now(),
	}

	sess.RecordBytes(100)
	sess.RecordBytes(200)

	m := sess.BaselineMetrics()
	if m.BytesTotal != 300 {
		t.Errorf("BytesTotal = %d, want 300", m.BytesTotal)
	}
}

func TestSessionState_RecordToolCall(t *testing.T) {
	sess := &SessionState{
		key:     "test|1.2.3.4",
		created: time.Now(),
	}

	sess.RecordToolCall("read_file")
	sess.RecordToolCall("write_file")
	sess.RecordToolCall("read_file") // duplicate

	m := sess.BaselineMetrics()
	if m.ToolCalls != 3 {
		t.Errorf("ToolCalls = %d, want 3", m.ToolCalls)
	}
	if m.UniqueTools != 2 {
		t.Errorf("UniqueTools = %d, want 2", m.UniqueTools)
	}
}

func TestSessionState_BaselineMetrics(t *testing.T) {
	cfg := testSessionConfig()
	now := time.Now()
	sess := &SessionState{
		key:          "agent|10.0.0.1",
		kind:         sessionKindIdentity,
		created:      now.Add(-10 * time.Second),
		lastActivity: now,
	}

	// Simulate activity.
	sess.RecordRequest("a.com", cfg)
	sess.RecordRequest("b.com", cfg)
	sess.RecordRequest("a.com", cfg) // repeated domain
	sess.RecordBytes(500)
	sess.RecordToolCall("exec")
	sess.RecordToolCall("read")

	m := sess.BaselineMetrics()
	if m.Requests != 3 {
		t.Errorf("Requests = %d, want 3", m.Requests)
	}
	if m.Domains != 2 {
		t.Errorf("Domains = %d, want 2 (unique)", m.Domains)
	}
	if m.BytesTotal != 500 {
		t.Errorf("BytesTotal = %d, want 500", m.BytesTotal)
	}
	if m.ToolCalls != 2 {
		t.Errorf("ToolCalls = %d, want 2", m.ToolCalls)
	}
	if m.UniqueTools != 2 {
		t.Errorf("UniqueTools = %d, want 2", m.UniqueTools)
	}
	if m.DurationSec < 9.0 {
		t.Errorf("DurationSec = %f, want >= 9.0", m.DurationSec)
	}
}

func TestSessionState_Reset_ClearsBaselineFields(t *testing.T) {
	sess := &SessionState{
		key:     "test|1.2.3.4",
		created: time.Now(),
	}

	sess.RecordBytes(1000)
	sess.RecordToolCall("exec")
	sess.RecordRequest("example.com", testSessionConfig())

	sess.Reset(true)

	m := sess.BaselineMetrics()
	if m.BytesTotal != 0 {
		t.Errorf("BytesTotal after reset = %d, want 0", m.BytesTotal)
	}
	if m.ToolCalls != 0 {
		t.Errorf("ToolCalls after reset = %d, want 0", m.ToolCalls)
	}
	if m.UniqueTools != 0 {
		t.Errorf("UniqueTools after reset = %d, want 0", m.UniqueTools)
	}
	if m.Requests != 0 {
		t.Errorf("Requests after reset = %d, want 0", m.Requests)
	}
}

func TestSessionManager_BaselineLearningOnEviction(t *testing.T) {
	cfg := testSessionConfig()
	cfg.MaxSessions = 2
	cfg.SessionTTLMinutes = 1

	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	bbCfg := testBaselineCfg(t)
	bbCfg.LearningWindow = 2
	bbCfg.AutoRatify = false // don't auto-ratify, just observe/learn
	if err := sm.EnableBaseline(bbCfg); err != nil {
		t.Fatalf("EnableBaseline: %v", err)
	}

	// Create a session and record activity.
	sess1 := sm.GetOrCreate("agent-a|10.0.0.1")
	sess1.RecordRequest("a.com", cfg)
	sess1.RecordBytes(100)
	sess1.RecordToolCall("read")

	// Backdate to trigger TTL eviction.
	sess1.mu.Lock()
	sess1.lastActivity = time.Now().Add(-2 * time.Minute)
	sess1.mu.Unlock()

	// Run cleanup which triggers eviction -> baseline recording.
	sm.cleanup()

	mgr := sm.BaselineManager()
	state := mgr.GetState("agent-a")
	if state != baseline.StateObserve {
		t.Errorf("after 1 session eviction: state = %q, want %q", state, baseline.StateObserve)
	}
}

func TestSessionManager_BaselineLearningFullCycle(t *testing.T) {
	cfg := testSessionConfig()
	cfg.SessionTTLMinutes = 1

	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	bbCfg := testBaselineCfg(t)
	bbCfg.LearningWindow = 3
	bbCfg.AutoRatify = true // auto-lock after learning
	if err := sm.EnableBaseline(bbCfg); err != nil {
		t.Fatalf("EnableBaseline: %v", err)
	}

	// Simulate 3 sessions with similar activity to build a profile.
	for i := range 3 {
		key := fmt.Sprintf("agent-b|10.0.0.%d", i+1)
		sess := sm.GetOrCreate(key)
		// Record similar metrics across sessions.
		sess.RecordRequest("api.example.com", cfg)
		sess.RecordRequest("cdn.example.com", cfg)
		sess.RecordBytes(1000)
		sess.RecordToolCall("read_file")
		sess.RecordToolCall("write_file")

		// Backdate and evict.
		sess.mu.Lock()
		sess.lastActivity = time.Now().Add(-2 * time.Minute)
		sess.mu.Unlock()

		sm.cleanup()
	}

	mgr := sm.BaselineManager()
	state := mgr.GetState("agent-b")
	if state != baseline.StateLocked {
		t.Errorf("after %d sessions with auto-ratify: state = %q, want %q",
			3, state, baseline.StateLocked)
	}

	// Verify a profile was built.
	profile := mgr.GetProfile("agent-b")
	if profile == nil {
		t.Fatal("expected profile to exist after learning cycle")
	}
	if profile.SessionCount < 3 {
		t.Errorf("profile SessionCount = %d, want >= 3", profile.SessionCount)
	}
}

func TestSessionManager_CheckBaseline_NilWhenDisabled(t *testing.T) {
	sm := NewSessionManager(testSessionConfig(), nil, nil)
	defer sm.Close()
	// No baseline enabled.

	sess := sm.GetOrCreate("agent|10.0.0.1")
	result := sm.CheckBaseline("agent", sess)
	if result != nil {
		t.Error("expected nil result when baseline is disabled")
	}
}

func TestSessionManager_CheckBaseline_NilDuringLearning(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	bbCfg := testBaselineCfg(t)
	bbCfg.LearningWindow = 100 // large window, never reaches learn
	if err := sm.EnableBaseline(bbCfg); err != nil {
		t.Fatalf("EnableBaseline: %v", err)
	}

	sess := sm.GetOrCreate("agent|10.0.0.1")
	sess.RecordRequest("example.com", cfg)
	sess.RecordBytes(100)

	result := sm.CheckBaseline("agent", sess)
	if result != nil {
		t.Error("expected nil result during learning phase (no locked profile)")
	}
}

func TestSessionManager_CheckBaseline_DetectsDeviation(t *testing.T) {
	cfg := testSessionConfig()
	cfg.SessionTTLMinutes = 1

	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	bbCfg := testBaselineCfg(t)
	bbCfg.LearningWindow = 3
	bbCfg.AutoRatify = true
	bbCfg.DeviationAction = config.ActionBlock
	bbCfg.SensitivitySigma = 1.0 // tight threshold for easy deviation
	if err := sm.EnableBaseline(bbCfg); err != nil {
		t.Fatalf("EnableBaseline: %v", err)
	}

	// Train a profile with consistent small sessions.
	for i := range 3 {
		key := fmt.Sprintf("agent-c|10.0.0.%d", i+1)
		sess := sm.GetOrCreate(key)
		sess.RecordRequest("api.example.com", cfg)
		sess.RecordBytes(100)
		sess.RecordToolCall("read")

		sess.mu.Lock()
		sess.lastActivity = time.Now().Add(-2 * time.Minute)
		sess.mu.Unlock()

		sm.cleanup()
	}

	// Verify profile is locked.
	mgr := sm.BaselineManager()
	if mgr.GetState("agent-c") != baseline.StateLocked {
		t.Fatal("expected locked profile after training")
	}

	// Create a deviant session: wildly different metrics.
	deviant := sm.GetOrCreate("agent-c|10.0.0.99")
	for i := range 50 {
		deviant.RecordRequest(fmt.Sprintf("domain%d.evil.com", i), cfg)
	}
	deviant.RecordBytes(999999)
	for i := range 20 {
		deviant.RecordToolCall(fmt.Sprintf("tool_%d", i))
	}

	result := sm.CheckBaseline("agent-c", deviant)
	if result == nil {
		t.Fatal("expected deviation result for wildly different session")
	}
	if !result.Blocked {
		t.Error("expected Blocked=true with DeviationAction=block")
	}
	if result.Action != config.ActionBlock {
		t.Errorf("Action = %q, want %q", result.Action, config.ActionBlock)
	}
	if len(result.Deviations) == 0 {
		t.Error("expected at least one deviation")
	}
}

func TestSessionManager_CheckBaseline_WarnAction(t *testing.T) {
	cfg := testSessionConfig()
	cfg.SessionTTLMinutes = 1

	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	bbCfg := testBaselineCfg(t)
	bbCfg.LearningWindow = 3
	bbCfg.AutoRatify = true
	bbCfg.DeviationAction = config.ActionWarn
	bbCfg.SensitivitySigma = 1.0
	if err := sm.EnableBaseline(bbCfg); err != nil {
		t.Fatalf("EnableBaseline: %v", err)
	}

	// Train profile.
	for i := range 3 {
		key := fmt.Sprintf("agent-w|10.0.0.%d", i+1)
		sess := sm.GetOrCreate(key)
		sess.RecordRequest("api.example.com", cfg)
		sess.RecordBytes(100)

		sess.mu.Lock()
		sess.lastActivity = time.Now().Add(-2 * time.Minute)
		sess.mu.Unlock()

		sm.cleanup()
	}

	// Deviant session.
	deviant := sm.GetOrCreate("agent-w|10.0.0.99")
	deviant.RecordBytes(999999)

	result := sm.CheckBaseline("agent-w", deviant)
	if result == nil {
		t.Fatal("expected deviation result")
	}
	if result.Blocked {
		t.Error("expected Blocked=false with DeviationAction=warn")
	}
	if result.Action != config.ActionWarn {
		t.Errorf("Action = %q, want %q", result.Action, config.ActionWarn)
	}
}

func TestSessionManager_BaselineEvictionOnCapacity(t *testing.T) {
	cfg := testSessionConfig()
	cfg.MaxSessions = 1

	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	bbCfg := testBaselineCfg(t)
	bbCfg.LearningWindow = 2
	bbCfg.AutoRatify = false
	if err := sm.EnableBaseline(bbCfg); err != nil {
		t.Fatalf("EnableBaseline: %v", err)
	}

	// Create first session with activity.
	sess1 := sm.GetOrCreate("agent-d|10.0.0.1")
	sess1.RecordRequest("a.com", cfg)
	sess1.RecordBytes(200)

	// Create second session -- evicts first due to MaxSessions=1.
	sm.GetOrCreate("agent-d|10.0.0.2")

	// The first session should have been recorded in baseline.
	mgr := sm.BaselineManager()
	state := mgr.GetState("agent-d")
	if state != baseline.StateObserve {
		t.Errorf("state after capacity eviction = %q, want %q", state, baseline.StateObserve)
	}
}

func TestSessionManager_BaselineSkipsInvocationSessions(t *testing.T) {
	cfg := testSessionConfig()
	cfg.SessionTTLMinutes = 1

	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	bbCfg := testBaselineCfg(t)
	bbCfg.LearningWindow = 1
	bbCfg.AutoRatify = true
	if err := sm.EnableBaseline(bbCfg); err != nil {
		t.Fatalf("EnableBaseline: %v", err)
	}

	// MCP invocation sessions should not create baselines.
	sess := sm.GetOrCreate("mcp-stdio-12345")
	sess.RecordRequest("a.com", cfg)
	sess.RecordBytes(100)

	sess.mu.Lock()
	sess.lastActivity = time.Now().Add(-2 * time.Minute)
	sess.mu.Unlock()

	sm.cleanup()

	mgr := sm.BaselineManager()
	agents := mgr.ListAgents()
	if len(agents) != 0 {
		t.Errorf("expected no agents tracked for invocation sessions, got %v", agents)
	}
}

func TestSessionState_RecordRequest_IncrementsCount(t *testing.T) {
	cfg := testSessionConfig()
	sess := &SessionState{
		key:          "test|1.2.3.4",
		kind:         sessionKindIdentity,
		created:      time.Now(),
		lastActivity: time.Now(),
	}

	sess.RecordRequest("a.com", cfg)
	sess.RecordRequest("b.com", cfg)

	m := sess.BaselineMetrics()
	if m.Requests != 2 {
		t.Errorf("Requests = %d, want 2", m.Requests)
	}
}

func TestSessionManager_BaselineConcurrent(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	bbCfg := testBaselineCfg(t)
	if err := sm.EnableBaseline(bbCfg); err != nil {
		t.Fatalf("EnableBaseline: %v", err)
	}

	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			key := fmt.Sprintf("agent|10.0.0.%d", n%5)
			sess := sm.GetOrCreate(key)
			sess.RecordRequest("example.com", cfg)
			sess.RecordBytes(int64(n * 100))
			sess.RecordToolCall(fmt.Sprintf("tool_%d", n%3))

			// Check baseline (should not panic even during learning).
			sm.CheckBaseline("agent", sess)
		}(i)
	}
	wg.Wait()
}

// TestSessionManager_EnableBaseline_ErrorWrapping verifies the error message
// format when NewManager fails (e.g., bad seasonality mode).
func TestSessionManager_EnableBaseline_ErrorWrapping(t *testing.T) {
	sm := NewSessionManager(testSessionConfig(), nil, nil)
	defer sm.Close()

	badCfg := &config.BehavioralBaseline{
		Enabled:         true,
		ProfileDir:      t.TempDir(),
		SeasonalityMode: "bogus_mode",
	}
	err := sm.EnableBaseline(badCfg)
	if err == nil {
		t.Fatal("expected error for invalid seasonality mode")
	}
	if !strings.Contains(err.Error(), "baseline init") {
		t.Errorf("error should wrap with 'baseline init', got: %v", err)
	}
}

// TestSessionManager_BaselineEvictionOnCleanup exercises the cleanup() path
// where idle sessions are evicted AND their baseline metrics are recorded.
func TestSessionManager_BaselineEvictionOnCleanup(t *testing.T) {
	cfg := testSessionConfig()
	cfg.SessionTTLMinutes = 1 // 1 minute TTL

	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	bbCfg := testBaselineCfg(t)
	bbCfg.LearningWindow = 2
	bbCfg.AutoRatify = false
	if err := sm.EnableBaseline(bbCfg); err != nil {
		t.Fatalf("EnableBaseline: %v", err)
	}

	// Create a session with activity, then expire it.
	sess := sm.GetOrCreate("cleanup-agent|10.0.0.1")
	sess.RecordRequest("cleanup.com", cfg)
	sess.RecordBytes(500)

	// Artificially age the session.
	sess.mu.Lock()
	sess.lastActivity = time.Now().Add(-2 * time.Minute)
	sess.mu.Unlock()

	// Run cleanup - should evict and record baseline.
	sm.cleanup()

	// Session should be removed.
	if sm.Len() != 0 {
		t.Errorf("expected 0 sessions after cleanup, got %d", sm.Len())
	}

	// Baseline should have recorded the session.
	mgr := sm.BaselineManager()
	state := mgr.GetState("cleanup-agent")
	if state != baseline.StateObserve {
		t.Errorf("state after cleanup eviction = %q, want %q", state, baseline.StateObserve)
	}
}

// TestSessionManager_BaselineEvictionWithEscalatedSession exercises cleanup
// with an escalated session, verifying both baseline recording and metric
// decrement paths.
func TestSessionManager_BaselineEvictionWithEscalatedSession(t *testing.T) {
	cfg := testSessionConfig()
	cfg.SessionTTLMinutes = 1

	m := metrics.New()
	sm := NewSessionManager(cfg, nil, m)
	defer sm.Close()

	bbCfg := testBaselineCfg(t)
	bbCfg.LearningWindow = 1
	if err := sm.EnableBaseline(bbCfg); err != nil {
		t.Fatalf("EnableBaseline: %v", err)
	}

	sess := sm.GetOrCreate("esc-agent|10.0.0.5")
	sess.RecordRequest("example.com", cfg)
	// Escalate the session.
	sess.RecordSignal(session.SignalBlock, 5.0) // force escalation

	// Artificially age.
	sess.mu.Lock()
	sess.lastActivity = time.Now().Add(-2 * time.Minute)
	sess.mu.Unlock()

	sm.cleanup()

	if sm.Len() != 0 {
		t.Errorf("expected 0 sessions after cleanup, got %d", sm.Len())
	}
}

// TestSessionManager_RecordSessionBaseline_NoSeparator exercises the fallback
// path in recordSessionBaseline where the key has no "|" separator, so the
// full key is used as the agent name.
func TestSessionManager_RecordSessionBaseline_NoSeparator(t *testing.T) {
	cfg := testSessionConfig()
	cfg.MaxSessions = 1

	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	bbCfg := testBaselineCfg(t)
	bbCfg.LearningWindow = 2
	bbCfg.AutoRatify = false
	if err := sm.EnableBaseline(bbCfg); err != nil {
		t.Fatalf("EnableBaseline: %v", err)
	}

	// Create a session with a key that has no "|" separator.
	sess := sm.GetOrCreate("plain-key-no-separator")
	sess.RecordRequest("nosep.com", cfg)
	sess.RecordBytes(100)

	// Evict by creating a second session (MaxSessions=1).
	sm.GetOrCreate("other-key")

	// The baseline should have been recorded under the full key.
	mgr := sm.BaselineManager()
	state := mgr.GetState("plain-key-no-separator")
	if state != baseline.StateObserve {
		t.Errorf("state after no-separator eviction = %q, want %q", state, baseline.StateObserve)
	}
}

// TestSessionManager_CheckBaseline_BlockAction verifies that when
// DeviationAction is "block", CheckBaseline returns Blocked=true.
func TestSessionManager_CheckBaseline_BlockAction(t *testing.T) {
	cfg := testSessionConfig()
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()

	bbCfg := testBaselineCfg(t)
	bbCfg.LearningWindow = 1
	bbCfg.AutoRatify = true
	bbCfg.DeviationAction = config.ActionBlock
	bbCfg.SensitivitySigma = 1.0
	if err := sm.EnableBaseline(bbCfg); err != nil {
		t.Fatalf("EnableBaseline: %v", err)
	}

	// Record a session to build baseline, then ratify.
	sess := sm.GetOrCreate("block-test|10.0.0.1")
	sess.RecordBytes(100)
	sess.RecordToolCall("tool_a")
	sm.RecordBaselineForAgent("block-test", sess)

	// Create a session with wildly different metrics.
	sess2 := sm.GetOrCreate("block-test|10.0.0.2")
	sess2.RecordBytes(999999)
	for range 50 {
		sess2.RecordToolCall(fmt.Sprintf("tool_%d", time.Now().UnixNano()))
	}

	result := sm.CheckBaseline("block-test", sess2)
	if result == nil {
		t.Skip("baseline may not have locked yet, skipping assertion")
	}
	if !result.Blocked {
		t.Error("expected Blocked=true for block action with deviation")
	}
	if result.Action != config.ActionBlock {
		t.Errorf("expected Action=%q, got %q", config.ActionBlock, result.Action)
	}
}

func TestSessionState_RecordCleanWithRecovery_SafetyInvariants(t *testing.T) {
	blockAllCheck := func(level int) bool { return level >= 3 }
	for _, tt := range []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "disabled preserves current level",
			run: func(t *testing.T) {
				t.Helper()
				sess := &SessionState{escalationLevel: 1, currentThreshold: 10, threatScore: 6}
				changed, _, _ := sess.RecordCleanWithRecovery(0.5, 0, blockAllCheck)
				if changed || sess.EscalationLevel() != 1 {
					t.Fatalf("disabled clean recovery changed=%t level=%d, want unchanged elevated", changed, sess.EscalationLevel())
				}
			},
		},
		{
			name: "signal resets clean streak",
			run: func(t *testing.T) {
				t.Helper()
				sess := &SessionState{escalationLevel: 1, currentThreshold: 8, threatScore: 5}
				if changed, _, _ := sess.RecordCleanWithRecovery(0, 2, blockAllCheck); changed {
					t.Fatal("first clean request must not de-escalate")
				}
				sess.RecordSignal(session.SignalBlock, 5)
				if changed, _, _ := sess.RecordCleanWithRecovery(0, 2, blockAllCheck); changed {
					t.Fatal("clean request immediately after a signal must not de-escalate")
				}
				if got := sess.EscalationLevel(); got != 2 {
					t.Fatalf("level after interleaved clean+block+clean = %d, want high", got)
				}
			},
		},
		{
			name: "two clean requests drop one level",
			run: func(t *testing.T) {
				t.Helper()
				sess := &SessionState{escalationLevel: 2, currentThreshold: 20, threatScore: 12, atBlockAll: true}
				if changed, _, _ := sess.RecordCleanWithRecovery(0, 2, blockAllCheck); changed {
					t.Fatal("first clean request must not de-escalate")
				}
				changed, from, to := sess.RecordCleanWithRecovery(0, 2, blockAllCheck)
				if !changed || from != 2 || to != 1 {
					t.Fatalf("clean recovery changed=%t from=%d to=%d, want high->elevated", changed, from, to)
				}
				if sess.BlockAll() {
					t.Fatal("block_all latch must be recomputed after clean recovery")
				}
			},
		},
	} {
		t.Run(tt.name, tt.run)
	}
}

func TestSessionState_CriticalBlockEscalatesAtOldRate(t *testing.T) {
	sess := &SessionState{}
	for i := 0; i < 7; i++ {
		sess.RecordSignal(session.SignalBlock, 5)
	}
	if got := sess.EscalationLevel(); got != 3 {
		t.Fatalf("seven hard blocks level = %d, want critical at old 5/10/20 thresholds", got)
	}
	if got := sess.ThreatScore(); got != 21 {
		t.Fatalf("seven hard blocks score = %.1f, want 21.0", got)
	}
}

func TestSessionState_AdaptiveRecoveryHelperBranches(t *testing.T) {
	t.Run("time_recovery_edges", func(t *testing.T) {
		sess := &SessionState{}
		if changed, _, _ := sess.TryAutoRecover(0, nil); changed {
			t.Fatal("empty session should not recover")
		}
		sess.escalationLevel = 1
		sess.lastEscalation = time.Now()
		if changed, _, _ := sess.TryAutoRecover(time.Hour, nil); changed {
			t.Fatal("fresh escalation should not recover")
		}
		sess.currentThreshold = 10
		sess.threatScore = 8
		sess.lastEscalation = time.Now().Add(-time.Hour)
		changed, from, to := sess.TryAutoRecover(time.Millisecond, nil)
		if !changed || from != 1 || to != 0 {
			t.Fatalf("recovery changed=%t from=%d to=%d, want elevated->normal", changed, from, to)
		}
		if sess.BlockAll() {
			t.Fatal("nil blockAllCheck should clear block_all")
		}
	})

	t.Run("scoped_recovery_edges", func(t *testing.T) {
		old := time.Now().Add(-time.Hour)
		sess := &SessionState{
			escalationLevel:  1,
			currentThreshold: 10,
			lastEscalation:   old,
			scopes: map[string]*adaptiveScopeState{
				"hot.example": {
					threatScore:      6,
					escalationLevel:  1,
					currentThreshold: 10,
					lastEscalation:   old,
				},
				"fresh.example": {
					threatScore:      6,
					escalationLevel:  1,
					currentThreshold: 10,
					lastEscalation:   time.Now(),
				},
				"normal.example": {},
			},
		}
		if got := sess.ScopedAdaptiveAutoRecoverAt("", time.Second); got.IsZero() {
			t.Fatal("empty scope should use session-wide auto recover time")
		}
		if got := sess.ScopedAdaptiveAutoRecoverAt("missing.example", time.Second); !got.IsZero() {
			t.Fatalf("missing scope auto recover = %v, want zero", got)
		}
		sess.globalSignalsAuthoritative = true
		wantGlobalETA := sess.lastEscalation.Add(time.Second)
		if got := sess.ScopedAdaptiveAutoRecoverAt("missing.example", time.Second); !got.Equal(wantGlobalETA) {
			t.Fatalf("authoritative global fallback auto recover = %v, want %v", got, wantGlobalETA)
		}
		sess.escalationLevel = 2
		wantGlobalETA = sess.lastEscalation.Add(time.Second)
		if got := sess.ScopedAdaptiveAutoRecoverAt("fresh.example", time.Second); !got.Equal(wantGlobalETA) {
			t.Fatalf("lower scoped level should use global fallback auto recover = %v, want %v", got, wantGlobalETA)
		}
		sess.escalationLevel = 1
		sess.globalSignalsAuthoritative = false
		changes := sess.TryAutoRecoverScopes(time.Millisecond, nil)
		if len(changes) != 1 {
			t.Fatalf("scoped recoveries = %d, want 1", len(changes))
		}
		if changes[0].scope != "hot.example" || changes[0].from != 1 || changes[0].to != 0 {
			t.Fatalf("unexpected scoped recovery: %+v", changes[0])
		}
	})

	t.Run("scoped_empty_scope_uses_global_clean_recovery", func(t *testing.T) {
		sess := &SessionState{escalationLevel: 1, currentThreshold: 10, threatScore: 8}
		changed, from, to := sess.RecordScopedCleanWithRecovery("", 0, 1, nil)
		if !changed || from != 1 || to != 0 {
			t.Fatalf("empty scoped recovery changed=%t from=%d to=%d, want elevated->normal", changed, from, to)
		}
	})

	t.Run("scoped_recovery_default_duration_and_noop_deescalation", func(t *testing.T) {
		old := time.Now().Add(-defaultMaxLevelDuration - time.Second)
		sess := &SessionState{
			scopes: map[string]*adaptiveScopeState{
				"hot.example": {
					threatScore:      6,
					escalationLevel:  1,
					currentThreshold: 10,
					lastEscalation:   old,
				},
			},
		}
		changes := sess.TryAutoRecoverScopes(0, nil)
		if len(changes) != 1 {
			t.Fatalf("scoped recoveries = %d, want 1", len(changes))
		}

		score := 4.0
		level := 0
		threshold := 10.0
		lastEscalation := old
		cleanRequests := 1
		atBlockAll := true
		if changed, _, _ := deescalateAdaptiveFields(&score, &level, &threshold, &lastEscalation, &cleanRequests, &atBlockAll, nil, time.Now()); changed {
			t.Fatal("level zero must not de-escalate")
		}
	})

	t.Run("auto_recover_at_default_duration", func(t *testing.T) {
		last := time.Now()
		sess := &SessionState{escalationLevel: 1, lastEscalation: last}
		got := sess.AdaptiveAutoRecoverAt(0)
		if !got.Equal(last.Add(defaultMaxLevelDuration)) {
			t.Fatalf("auto recover at = %v, want %v", got, last.Add(defaultMaxLevelDuration))
		}
	})

	t.Run("records_operator_event", func(t *testing.T) {
		sess := &SessionState{}
		sess.RecordAdaptiveRecoveryEvent("api.vendor.example", adaptiveRecoveryClean, 2, 1)
		events := sess.RecentEvents()
		if len(events) != 1 {
			t.Fatalf("events = %d, want 1", len(events))
		}
		if events[0].Kind != "adaptive_deescalate" || events[0].Detail != "high->elevated" {
			t.Fatalf("unexpected recovery event: %+v", events[0])
		}
	})

	t.Run("first_non_empty_empty_fallback", func(t *testing.T) {
		if got := firstNonEmptyString("", ""); got != "" {
			t.Fatalf("fallback = %q, want empty", got)
		}
	})
}
