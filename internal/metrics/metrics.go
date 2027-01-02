// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package metrics provides Prometheus instrumentation and a JSON stats endpoint
// for the Pipelock fetch proxy.
//
// The package is split into per-feature files. metrics.go owns the Metrics
// struct definition and the New constructor; per-feature files
// (proxy.go, websocket.go, dlp.go, session.go, tls.go, airlock.go,
// cross_request.go, scan_api.go, kill_switch.go, shield.go, capture.go)
// own the corresponding metric handles and Record/Set methods. The JSON
// stats and Prometheus HTTP handlers live in stats_handler.go.
package metrics

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// DoWAgentDefault is the reserved denial-of-wallet agent label for events
// without a configured agent identity. It never collapses into _other.
const DoWAgentDefault = "_default"

// Metrics collects Prometheus counters and histograms for the fetch proxy.
type Metrics struct {
	registry *prometheus.Registry

	// Proxy / tunnel / SNI / reverse proxy (proxy.go).
	requestsTotal           *prometheus.CounterVec
	scannerHits             *prometheus.CounterVec
	urlDecisions            map[urlDecisionKey][decisionOutcomeCount]prometheus.Counter
	denialOfWalletEvents    *prometheus.CounterVec
	requestLatency          prometheus.Histogram
	tunnelsTotal            *prometheus.CounterVec
	tunnelDuration          prometheus.Histogram
	tunnelBytes             prometheus.Counter
	activeTunnels           prometheus.Gauge
	sniTotal                *prometheus.CounterVec
	reverseProxyRequests    *prometheus.CounterVec
	reverseProxyScanBlocked *prometheus.CounterVec

	// WebSocket (websocket.go).
	wsConnectionsTotal *prometheus.CounterVec
	wsDuration         prometheus.Histogram
	wsBytes            *prometheus.CounterVec
	activeWS           prometheus.Gauge
	wsFrames           *prometheus.CounterVec
	wsScanHits         *prometheus.CounterVec
	wsRedirectHints    prometheus.Counter

	// DLP / address protection / file sentry (dlp.go).
	egress                      egressObservations
	collection                  egressCollection
	bodyDLPHits                 *prometheus.CounterVec
	bodyEntropyHits             *prometheus.CounterVec
	bodyInjectionHits           *prometheus.CounterVec
	bodyRedactions              *prometheus.CounterVec
	headerDLPHits               *prometheus.CounterVec
	dlpWarnMatches              *prometheus.CounterVec
	dlpDroppedMatches           *prometheus.CounterVec
	dlpCredentialAudienceAllows *prometheus.CounterVec
	issuerIDBlocks              *prometheus.CounterVec
	AddressFindings             *prometheus.CounterVec
	FileSentryFindings          *prometheus.CounterVec

	// Sessions / adaptive enforcement / chain detection (session.go).
	sessionAnomalies            *prometheus.CounterVec
	sessionEscalations          *prometheus.CounterVec
	sessionsActive              prometheus.Gauge
	sessionsEvicted             prometheus.Counter
	adaptiveUpgrades            *prometheus.CounterVec
	adaptiveSessionsCurrent     *adaptiveSessionGauge
	sessionAutoDeescalations    *prometheus.CounterVec
	adaptiveResidualExpirations prometheus.Counter
	chainDetections             *prometheus.CounterVec

	// TLS interception (tls.go).
	tlsInterceptTotal    *prometheus.CounterVec
	tlsCertCacheSize     prometheus.Gauge
	tlsHandshakeDuration *prometheus.HistogramVec
	tlsRequestBlocked    *prometheus.CounterVec
	tlsResponseBlocked   *prometheus.CounterVec

	// Airlock graduated quarantine (airlock.go).
	airlockSessions       *prometheus.GaugeVec
	airlockTransitions    *prometheus.CounterVec
	airlockDenials        *prometheus.CounterVec
	airlockDrainCompleted prometheus.Counter
	airlockDrainTimeout   prometheus.Counter

	// Request policy operation safety rails (requestpolicy.go).
	requestPolicyDecisions *prometheus.CounterVec

	// Git push allowlist observations (gitpush.go). Enforce-mode refusals
	// keep the shared blocked counter and do not increment this one.
	gitPushDecisions *prometheus.CounterVec

	// Cross-request exfiltration detection (cross_request.go).
	CrossRequestEntropyExceeded          prometheus.Counter
	CrossRequestDLPMatch                 prometheus.Counter
	CrossRequestFragmentCapacityExceeded prometheus.Counter
	CrossRequestPathDepthExceeded        prometheus.Counter
	CrossRequestJSONPartitionFallback    *prometheus.CounterVec
	CrossRequestFragmentOwnerMismatch    prometheus.Counter
	CrossRequestFragmentBytes            prometheus.Gauge

	// Scan API (scan_api.go).
	ScanAPIRequests *prometheus.CounterVec
	ScanAPIDuration *prometheus.HistogramVec
	ScanAPIFindings *prometheus.CounterVec
	ScanAPIErrors   *prometheus.CounterVec
	ScanAPIInflight prometheus.Gauge

	// Kill switch (kill_switch.go).
	killSwitchDenials *prometheus.CounterVec

	// Browser shield + response scan exemption (shield.go).
	shieldRewrites                          *prometheus.CounterVec
	shieldBytesStripped                     *prometheus.CounterVec
	shieldShimsInjected                     *prometheus.CounterVec
	shieldSkipped                           *prometheus.CounterVec
	shieldOversizeScanHead                  *prometheus.CounterVec
	shieldLatency                           *prometheus.HistogramVec
	responseScanExemptTotal                 *prometheus.CounterVec
	responseSuppressedMatches               *prometheus.CounterVec
	responseScanExemptOverCapUnscannedTotal *prometheus.CounterVec

	// Capture (capture.go).
	CaptureDropped              prometheus.Counter
	captureSessionIDSanitized   *prometheus.CounterVec
	captureActionClassSanitized *prometheus.CounterVec

	// Conductor audit transport (conductor.go).
	conductorAuditQueuePending         prometheus.Gauge
	conductorAuditQueueInflight        prometheus.Gauge
	conductorAuditQueueDead            prometheus.Gauge
	conductorAuditQueueUnresolved      prometheus.Gauge
	conductorAuditQueueErrors          prometheus.Counter
	conductorAuditQueueLastSample      prometheus.Gauge
	conductorAuditLastSuccess          prometheus.Gauge
	conductorAuditWorkerRunning        prometheus.Gauge
	conductorAuditDeliveries           *prometheus.CounterVec
	conductorAuditSessionFirstObserved prometheus.Counter
	conductorServerRequests            *prometheus.CounterVec
	conductorServerDuration            *prometheus.HistogramVec
	conductorServerAuditIngest         *prometheus.CounterVec
	conductorServerAuditQueries        *prometheus.CounterVec
	conductorEmergencyQuarantine       *prometheus.CounterVec
	conductorPolicyHashStatuses        *prometheus.GaugeVec

	// Learn-and-lock observation pipeline (learn.go).
	learnObservationEvents        *prometheus.CounterVec
	learnRegulatedDataBlocked     *prometheus.CounterVec
	learnUnclassifiedActions      prometheus.Counter
	learnUnclassifiedRate         prometheus.Gauge
	learnInferenceClassifications *prometheus.CounterVec
	learnInferenceFloorFailures   *prometheus.CounterVec
	learnCaptureRecords           prometheus.Counter
	learnCaptureDropped           prometheus.Counter

	// Mediation envelope verification (envelope.go).
	envelopeVerifyTotal *prometheus.CounterVec

	// Signed action-receipt emission (receipt.go).
	receiptEmitFailures      *prometheus.CounterVec
	requiredReceiptBlockings *prometheus.CounterVec
	receiptEmitFailureCounts map[string]int64
	requiredReceiptBlocks    map[string]int64

	// Evidence health (evidence.go).
	evidenceTornTails           prometheus.Counter
	evidenceTornTailPresent     prometheus.Gauge
	evidenceTornTailSeen        map[evidenceTornTailKey]struct{}
	evidenceTornTailStats       EvidenceTornTailStats
	evidenceSequenceGaps        *prometheus.CounterVec
	evidenceHeartbeatInterval   prometheus.Gauge
	evidenceLastAnchorTimestamp prometheus.Gauge
	evidenceAnchoredFinalSeq    prometheus.Gauge
	evidenceFsyncErrors         *prometheus.CounterVec
	evidenceWitnessFailures     *prometheus.CounterVec
	evidenceAELRequirements     *prometheus.GaugeVec
	evidenceSelfAuditOK         prometheus.Gauge
	evidenceSelfAuditFailed     bool // guarded by mu, sticky until restart
	evidenceSelfAuditFailures   *prometheus.CounterVec
	evidenceAnchorStateSkipped  prometheus.Counter
	evidenceAutoAnchorAttempts  prometheus.Counter
	evidenceAutoAnchorSuccesses prometheus.Counter
	evidenceAutoAnchorFailures  prometheus.Counter
	evidenceSequenceGapCounts   map[string]int64
	evidenceFsyncErrorCounts    map[string]int64
	evidenceSelfAuditFailCounts map[string]int64
	evidenceAutoAnchorStats     EvidenceAutoAnchorStats
	evidenceRequirementValues   map[string]bool
	evidenceHealthFunc          func() (EvidenceHealthStats, bool)
	egressEvidenceFunc          func() (EgressEvidenceStats, bool)
	egressEvidenceScopeFuncs    map[string]func() (EgressEvidenceStats, bool)
	evidenceCollector           *evidenceCollector

	// Rule bundle loading state (rule_bundles.go).
	ruleBundlesDegraded prometheus.Gauge

	// Enterprise durable SIEM forwarder (siem_forwarder.go).
	siemForwarderQueued      prometheus.Gauge
	siemForwarderDelivered   prometheus.Counter
	siemForwarderFailed      prometheus.Counter
	siemForwarderDropped     prometheus.Counter
	siemForwarderLastSuccess prometheus.Gauge
	siemForwarderSpoolBytes  prometheus.Gauge

	// Built-in audit sink delivery health (audit_sinks.go).
	auditSinkCollector *auditSinkCollector

	// Stats endpoint state (stats_handler.go).
	mu                     sync.Mutex
	startTime              time.Time
	topBlockedDomains      map[string]int64
	topScannerHits         map[string]int64
	topAnomalyTypes        map[string]int64
	allowedCount           int64
	blockedCount           int64
	tunnelCount            int64
	wsConnectionCount      int64
	sessionActiveCount     int64
	sessionAnomalyCount    int64
	sessionEscalationCount int64
	agentStats             map[string]*agentCounters
	denialOfWalletAgents   map[string]struct{}
	degradedRuleBundles    []string

	// Cross-request exfiltration stats callback (for JSON /stats endpoint).
	// Called on each /stats request to get live CEE state.
	CEEStatsFunc func() CEEStats
}

// agentCounters tracks per-agent request counts for the /stats endpoint.
// Cardinality is bounded because callers pass the resolved profile name
// (not the raw header value), which falls back to "_default" for unknown agents.
type agentCounters struct {
	Allowed int64
	Blocked int64
	Tunnels int64
}

// New creates a Metrics instance with its own Prometheus registry. Each
// per-feature register helper allocates that feature's metric handles,
// registers them with reg, and stores them on m. Splitting the
// constructor like this keeps each bundle's wiring colocated with the
// methods that use it without changing the underlying registry pattern
// (one registry per Metrics, one MustRegister call site per feature).
func New() *Metrics {
	reg := prometheus.NewRegistry()

	m := &Metrics{
		registry:                    reg,
		startTime:                   time.Now(),
		collection:                  egressCollection{start: time.Now()},
		topBlockedDomains:           make(map[string]int64),
		topScannerHits:              make(map[string]int64),
		topAnomalyTypes:             make(map[string]int64),
		agentStats:                  make(map[string]*agentCounters),
		denialOfWalletAgents:        map[string]struct{}{DoWAgentDefault: {}},
		receiptEmitFailureCounts:    make(map[string]int64),
		requiredReceiptBlocks:       make(map[string]int64),
		evidenceSequenceGapCounts:   make(map[string]int64),
		evidenceFsyncErrorCounts:    make(map[string]int64),
		evidenceSelfAuditFailCounts: make(map[string]int64),
		evidenceRequirementValues:   make(map[string]bool),
	}

	m.registerProxyMetrics(reg)
	m.registerDecisionMetrics(reg)
	m.registerWSMetrics(reg)
	m.registerDLPMetrics(reg)
	m.registerIssuerIDMetrics(reg)
	m.registerSessionMetrics(reg)
	m.registerTLSMetrics(reg)
	m.registerAirlockMetrics(reg)
	m.registerRequestPolicyMetrics(reg)
	m.registerGitPushMetrics(reg)
	m.registerCrossRequestMetrics(reg)
	m.registerScanAPIMetrics(reg)
	m.registerKillSwitchMetrics(reg)
	m.registerShieldMetrics(reg)
	m.registerCaptureMetrics(reg)
	m.registerConductorMetrics(reg)
	m.registerLearnMetrics(reg)
	m.registerEnvelopeMetrics(reg)
	m.registerReceiptMetrics(reg)
	m.registerEvidenceMetrics(reg)
	m.registerRuleBundleMetrics(reg)
	m.registerSIEMForwarderMetrics(reg)
	m.auditSinkCollector = newAuditSinkCollector()
	reg.MustRegister(m.auditSinkCollector)

	// Built-in Go runtime + process collectors. These expose
	// go_memstats_heap_alloc_bytes, go_goroutines, process_resident_memory_bytes,
	// and friends. Useful for operators capacity-planning pipelock and for the
	// agent-egress benchmark to record runtime memory alongside RSS without
	// adding a separate /debug/vars endpoint.
	reg.MustRegister(collectors.NewGoCollector())
	reg.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))

	return m
}

// Registry returns the underlying Prometheus registry for test assertions.
func (m *Metrics) Registry() *prometheus.Registry {
	return m.registry
}

// agentCounter returns the per-agent counters, creating them on first access.
// Must be called with m.mu held.
func (m *Metrics) agentCounter(agent string) *agentCounters {
	ac := m.agentStats[agent]
	if ac == nil {
		ac = &agentCounters{}
		m.agentStats[agent] = ac
	}
	return ac
}

// RegisterInfo registers a pipelock_info gauge with the given version label.
// This is a standard Prometheus info metric (always 1) that lets Grafana
// display which version each agent runs.
func (m *Metrics) RegisterInfo(version string) {
	info := prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace:   "pipelock",
		Name:        "info",
		Help:        "Pipelock build information.",
		ConstLabels: prometheus.Labels{"version": version},
	})
	info.Set(1)
	m.registry.MustRegister(info)
}
