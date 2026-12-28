//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package metrics

import (
	"strconv"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/auditbatcher"
	"github.com/prometheus/client_golang/prometheus"
)

var conductorPolicyHashStatuses = []conductor.PolicyHashStatus{
	conductor.PolicyHashCurrent,
	conductor.PolicyHashKnownLegacy,
	conductor.PolicyHashUnknownUnverified,
}

func (m *Metrics) registerConductorMetrics(reg *prometheus.Registry) {
	m.conductorAuditQueuePending = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "pipelock",
		Name:      "conductor_audit_queue_pending",
		Help:      "Last sampled Conductor audit batches awaiting first delivery or retry.",
	})
	m.conductorAuditQueueInflight = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "pipelock",
		Name:      "conductor_audit_queue_inflight",
		Help:      "Last sampled Conductor audit batches claimed for delivery.",
	})
	m.conductorAuditQueueDead = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "pipelock",
		Name:      "conductor_audit_queue_dead",
		Help:      "Last sampled Conductor audit dead letters.",
	})
	m.conductorAuditQueueUnresolved = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "pipelock",
		Name:      "conductor_audit_queue_unresolved",
		Help:      "Whether the follower set aside an unfinished record since opening this queue (1 yes, 0 none observed).",
	})
	m.conductorAuditQueueErrors = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "conductor_audit_queue_errors_total",
		Help:      "Failed local attempts by the follower transport to claim a batch or save a delivery result.",
	})
	m.conductorAuditQueueLastSample = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "pipelock",
		Name:      "conductor_audit_queue_last_sample_timestamp_seconds",
		Help:      "Unix time of the last complete audit queue sample in this process, or zero before the first sample.",
	})
	m.conductorAuditLastSuccess = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "pipelock",
		Name:      "conductor_audit_last_success_timestamp_seconds",
		Help:      "Unix time of the last confirmed audit delivery settled locally in this process, or zero before the first success.",
	})
	m.conductorAuditWorkerRunning = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "pipelock",
		Name:      "conductor_audit_worker_running",
		Help:      "Whether the follower audit delivery loop is running (1) or stopped (0). This excludes the final drain.",
	})
	m.conductorAuditDeliveries = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "conductor_audit_deliveries_total",
		Help:      "Follower audit delivery outcomes and producer queue events.",
	}, []string{"outcome", "reason"})
	m.conductorServerRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "conductor_server_requests_total",
		Help:      "Total Conductor server HTTP requests by route, method, and status code.",
	}, []string{"route", "method", "status"})
	m.conductorServerDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "pipelock",
		Name:      "conductor_server_request_duration_seconds",
		Help:      "Conductor server HTTP request duration by route and method.",
		Buckets:   prometheus.DefBuckets,
	}, []string{"route", "method"})
	m.conductorAuditSessionFirstObserved = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "conductor_server_audit_session_first_observed_total",
		Help:      "Total validated follower sessions first observed in committed audit evidence. Retries and later batches do not count.",
	})
	m.conductorServerAuditIngest = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "conductor_server_audit_ingest_total",
		Help:      "Total Conductor server audit ingest outcomes.",
	}, []string{"outcome", "reason"})
	m.conductorServerAuditQueries = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "conductor_server_audit_queries_total",
		Help:      "Total Conductor server audit query outcomes.",
	}, []string{"outcome", "reason"})
	m.conductorEmergencyQuarantine = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "conductor_emergency_quarantine_total",
		Help:      "Total Conductor emergency-control records dropped at a leader read path because they failed signature verification against the trusted control keys.",
	}, []string{"control", "reason"})
	m.conductorPolicyHashStatuses = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "pipelock",
		Name:      "conductor_policy_bundle_policy_hash_status_count",
		Help: "Conductor policy bundles by policy hash status, counted when the store " +
			"was loaded at startup. It is a snapshot and does not move as bundles are " +
			"published; alert on unknown_unverified, which can only change across a restart.",
	}, []string{"status"})
	reg.MustRegister(
		m.conductorAuditQueuePending,
		m.conductorAuditQueueInflight,
		m.conductorAuditQueueDead,
		m.conductorAuditQueueUnresolved,
		m.conductorAuditQueueErrors,
		m.conductorAuditQueueLastSample,
		m.conductorAuditLastSuccess,
		m.conductorAuditWorkerRunning,
		m.conductorAuditDeliveries,
		m.conductorAuditSessionFirstObserved,
		m.conductorServerRequests,
		m.conductorServerDuration,
		m.conductorServerAuditIngest,
		m.conductorServerAuditQueries,
		m.conductorEmergencyQuarantine,
		m.conductorPolicyHashStatuses,
	)
}

func (m *Metrics) RecordConductorAuditQueue(stats auditbatcher.Stats) {
	if m == nil {
		return
	}
	m.RecordConductorAuditQueueActivity(stats.Pending, stats.Inflight)
	m.conductorAuditQueueDead.Set(float64(stats.Dead))
	m.conductorAuditQueueLastSample.SetToCurrentTime()
}

// RecordConductorAuditQueueActivity updates active leases without
// advancing the time of the most recent complete queue sample.
func (m *Metrics) RecordConductorAuditQueueActivity(pending, inflight int) {
	if m == nil {
		return
	}
	m.conductorAuditQueuePending.Set(float64(pending))
	m.conductorAuditQueueInflight.Set(float64(inflight))
}

func (m *Metrics) SetConductorAuditQueueUnresolved(unresolved bool) {
	if m != nil {
		m.conductorAuditQueueUnresolved.Set(boolFloat(unresolved))
	}
}

func (m *Metrics) RecordConductorAuditQueueError() {
	if m != nil {
		m.conductorAuditQueueErrors.Inc()
	}
}

func (m *Metrics) SetConductorAuditWorkerRunning(running bool) {
	if m == nil {
		return
	}
	m.conductorAuditWorkerRunning.Set(boolFloat(running))
}

func (m *Metrics) RecordConductorAuditDelivery(outcome, reason string) {
	if m == nil {
		return
	}
	m.conductorAuditDeliveries.WithLabelValues(outcome, reason).Inc()
	if outcome == "success" {
		m.conductorAuditLastSuccess.SetToCurrentTime()
	}
}

func (m *Metrics) RecordConductorServerRequest(route, method string, status int, duration time.Duration) {
	if m == nil {
		return
	}
	m.conductorServerRequests.WithLabelValues(route, method, strconv.Itoa(status)).Inc()
	m.conductorServerDuration.WithLabelValues(route, method).Observe(duration.Seconds())
}

func (m *Metrics) RecordConductorServerAuditIngest(outcome, reason string) {
	if m == nil {
		return
	}
	m.conductorServerAuditIngest.WithLabelValues(outcome, reason).Inc()
}

func (m *Metrics) RecordConductorServerAuditQuery(outcome, reason string) {
	if m == nil {
		return
	}
	m.conductorServerAuditQueries.WithLabelValues(outcome, reason).Inc()
}

// RecordConductorEmergencyQuarantine counts an emergency-control record dropped
// at a leader read path because it failed Ed25519 signature verification against
// the trusted control keys. control is "rollback" or "remote_kill"; reason
// classifies the failure (signature_verification_failed,
// untrusted_or_rotated_signer, or nil_resolver).
func (m *Metrics) RecordConductorEmergencyQuarantine(control, reason string) {
	if m == nil {
		return
	}
	m.conductorEmergencyQuarantine.WithLabelValues(control, reason).Inc()
}

// RecordConductorPolicyHashStatusCounts sets the bounded status gauge for
// policy bundles loaded from the Conductor store. It deliberately iterates the
// three known statuses instead of ranging over counts so a corrupt or future
// status string cannot create unbounded label cardinality.
func (m *Metrics) RecordConductorPolicyHashStatusCounts(counts map[conductor.PolicyHashStatus]int) {
	if m == nil {
		return
	}
	for _, status := range conductorPolicyHashStatuses {
		m.conductorPolicyHashStatuses.WithLabelValues(string(status)).Set(float64(counts[status]))
	}
}

// RecordConductorServerAuditSessionFirstObserved records one newly committed
// follower session. Retries and later batches in that session do not count.
func (m *Metrics) RecordConductorServerAuditSessionFirstObserved() {
	if m != nil {
		m.conductorAuditSessionFirstObserved.Inc()
	}
}
