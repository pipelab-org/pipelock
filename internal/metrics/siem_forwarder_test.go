//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package metrics

import (
	"testing"
	"time"
)

func TestSIEMForwarderMetricsEnterprise(t *testing.T) {
	t.Parallel()
	m := New()
	m.SetQueued(3)
	m.SetLastSuccess(time.Unix(1, 0))
	m.SetSpoolBytes(8192)
	body := scrapeMetrics(t, m)
	checkExportedSample(t, body, "pipelock_siem_forwarder_queued 3")
	checkExportedSample(t, body, "pipelock_siem_forwarder_last_success_timestamp_seconds 1")
	checkExportedSample(t, body, "pipelock_siem_forwarder_spool_bytes 8192")

	// Distinct totals catch swaps between the three outcome counters.
	m.RecordDelivered()
	m.RecordFailed()
	m.RecordFailed()
	for range 3 {
		m.RecordDropped()
	}
	m.SetQueued(5)
	m.SetLastSuccess(time.Unix(1_700_000_000, 0))
	m.SetSpoolBytes(4096)

	body = scrapeMetrics(t, m)
	checkExportedSample(t, body, "pipelock_siem_forwarder_queued 5")
	checkExportedSample(t, body, "pipelock_siem_forwarder_delivered_total 1")
	checkExportedSample(t, body, "pipelock_siem_forwarder_failed_total 2")
	checkExportedSample(t, body, "pipelock_siem_forwarder_dropped_total 3")
	checkExportedSample(t, body, "pipelock_siem_forwarder_last_success_timestamp_seconds 1.7e+09")
	checkExportedSample(t, body, "pipelock_siem_forwarder_spool_bytes 4096")
}
