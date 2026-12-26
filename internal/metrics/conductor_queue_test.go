//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package metrics

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor/auditbatcher"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestConductorQueueObservationLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &Metrics{}
		registry := prometheus.NewRegistry()
		m.registerConductorMetrics(registry)
		check := func(running, sampled, confirmed, unresolved bool) {
			t.Helper()
			want := map[string]bool{
				"pipelock_conductor_audit_worker_running":                      running,
				"pipelock_conductor_audit_queue_unresolved":                    unresolved,
				"pipelock_conductor_audit_queue_last_sample_timestamp_seconds": sampled,
				"pipelock_conductor_audit_last_success_timestamp_seconds":      confirmed,
			}
			families, err := registry.Gather()
			if err != nil {
				t.Fatal(err)
			}
			for _, family := range families {
				name := family.GetName()
				active, ok := want[name]
				if !ok {
					continue
				}
				if len(family.Metric) != 1 || len(family.Metric[0].Label) != 0 {
					t.Fatalf("unexpected series or labels for %s", name)
				}
				value := family.Metric[0].GetGauge().GetValue()
				if (active && value <= 0) || (!active && value != 0) {
					t.Errorf("%s = %v, want positive=%t", name, value, active)
				}
				delete(want, name)
			}
			if len(want) != 0 {
				t.Fatalf("missing measurements %v", want)
			}
		}
		check(false, false, false, false)
		keyring, err := auditbatcher.NewKeyring()
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		q, err := auditbatcher.Open(auditbatcher.Config{Dir: dir, Keyring: keyring})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = q.Close() }()
		tr, err := auditbatcher.NewTransport(auditbatcher.TransportConfig{
			Queue: q, Metrics: m, BaseURL: "https://api.vendor.example", Client: idleAuditClient{t},
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- tr.Run(ctx) }()
		synctest.Wait()
		check(true, true, false, false)
		m.RecordConductorAuditDelivery("retry", "network_error")
		m.RecordConductorAuditDelivery("drop", "max_retries")
		check(true, true, false, false)
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		check(false, true, false, false)
		if err := tr.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		pending := filepath.Join(dir, "pending")
		offline := filepath.Join(dir, "offline")
		if err := os.Rename(pending, offline); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := tr.DeliverOnce(t.Context()); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("missing queue directory: %v", err)
			}
		}
		if err := os.Rename(offline, pending); err != nil {
			t.Fatal(err)
		}
		if err := tr.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		check(false, true, false, false)
		// A missing lease leaves nothing for the directory gauges to count.
		if err := q.Drop("missing.json", "http_client_error"); err == nil {
			t.Fatal("dropping an absent record succeeded")
		}
		if err := tr.Drain(t.Context()); err == nil {
			t.Fatal("drain reported an empty queue after an unresolved record")
		}
		check(false, true, false, true)
		m.RecordConductorAuditDelivery("success", "success")
		check(false, true, true, true)
		families, err := registry.Gather()
		if err != nil {
			t.Fatal(err)
		}
		for _, family := range families {
			if family.GetName() == "pipelock_conductor_audit_queue_errors_total" {
				if len(family.Metric) != 1 || len(family.Metric[0].Label) != 0 || family.Metric[0].GetCounter().GetValue() != 2 {
					t.Fatal("count only failed queue operations, in a single series")
				}
				return
			}
		}
		t.Fatal("queue operation errors are missing")
	})
}

type idleAuditClient struct{ t *testing.T }

func (c idleAuditClient) Do(*http.Request) (*http.Response, error) {
	c.t.Error("empty queue sent an upload")
	return nil, errors.New("unexpected upload")
}

func TestConductorActiveQueueSample(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &Metrics{}
		m.registerConductorMetrics(prometheus.NewRegistry())
		m.RecordConductorAuditQueue(auditbatcher.Stats{Pending: 1, Dead: 2})
		sampled := testutil.ToFloat64(m.conductorAuditQueueLastSample)
		<-time.After(100 * time.Millisecond)
		m.RecordConductorAuditQueueActivity(0, 1)
		if testutil.ToFloat64(m.conductorAuditQueuePending) != 0 || testutil.ToFloat64(m.conductorAuditQueueInflight) != 1 || testutil.ToFloat64(m.conductorAuditQueueDead) != 2 {
			t.Fatal("active update lost the lease or changed the retained count")
		}
		if sampled <= 0 || testutil.ToFloat64(m.conductorAuditQueueLastSample) != sampled {
			t.Fatal("active counts reported a new complete sample")
		}
		m.RecordConductorAuditQueue(auditbatcher.Stats{Dead: 3})
		if testutil.ToFloat64(m.conductorAuditQueueDead) != 3 || testutil.ToFloat64(m.conductorAuditQueueLastSample) <= sampled {
			t.Fatal("full sample did not advance after the last claim")
		}
	})
}
