//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package auditbatcher

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor"
)

func acceptTestUpload(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	var upload batchUpload
	if err := json.NewDecoder(r.Body).Decode(&upload); err != nil {
		t.Error(err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write(auditAckBody(t, upload.Envelope, "accepted", false))
}

func auditAckBody(t *testing.T, env conductor.AuditBatchEnvelope, status string, standalone bool) []byte {
	t.Helper()
	hash, err := env.CanonicalHash()
	if err != nil {
		t.Error(err)
		return nil
	}
	fields := map[string]any{"status": status, "batch_id": env.BatchID}
	if standalone {
		fields["canonical_hash"] = hash
	} else {
		fields["envelope_hash"] = hash
		fields["seq_start"] = env.SeqStart
		fields["seq_end"] = env.SeqEnd
		fields["accepted_at"] = env.EmittedAt.Add(time.Second)
	}
	data, err := json.Marshal(fields)
	if err != nil {
		t.Error(err)
		return nil
	}
	return data
}

func TestTransportAcknowledgment(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	b := signedTestBatch(t, "ack-batch", priv)
	accepted := auditAckBody(t, b.Envelope, "accepted", false)
	standalone := auditAckBody(t, b.Envelope, "accepted", true)
	fit := append(bytes.Clone(accepted), bytes.Repeat([]byte{' '}, 1024-len(accepted))...)
	changeIn := func(body []byte, field string, value any) []byte {
		var fields map[string]any
		if err := json.Unmarshal(body, &fields); err != nil {
			t.Fatal(err)
		}
		if value == nil {
			delete(fields, field)
		} else {
			fields[field] = value
		}
		out, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	change := func(field string, value any) []byte { return changeIn(accepted, field, value) }
	// Conductor 2.6 sent the same identity fields without a status, both on
	// first receipt and when the batch was already stored.
	conductor26 := change("status", nil)
	for _, tc := range []struct {
		name string
		code int
		body []byte
		ok   bool
	}{
		{"conductor", 202, accepted, true},
		{"conductor duplicate", 202, auditAckBody(t, b.Envelope, "duplicate", false), true},
		{"standalone", 202, standalone, true},
		{"standalone duplicate", 202, auditAckBody(t, b.Envelope, "duplicate", true), true},
		{"conductor 2.6", 202, conductor26, true},
		{"conductor 2.6 not accepted", 200, conductor26, false},
		{"conductor 2.6 missing batch", 202, changeIn(conductor26, "batch_id", nil), false},
		{"conductor 2.6 missing digest", 202, changeIn(conductor26, "envelope_hash", nil), false},
		{"conductor 2.6 other batch", 202, changeIn(conductor26, "batch_id", "other-batch"), false},
		{"conductor 2.6 other digest", 202, changeIn(conductor26, "envelope_hash", testHash("other")), false},
		{"conductor 2.6 other end", 202, changeIn(conductor26, "seq_end", 12), false},
		{"conductor 2.6 missing range", 202, changeIn(conductor26, "seq_start", nil), false},
		{"conductor 2.6 missing time", 202, changeIn(conductor26, "accepted_at", nil), false},
		{"conductor 2.6 oversize", 202, append(bytes.Clone(conductor26), bytes.Repeat([]byte{' '}, 1024)...), false},
		{"null status", 202, bytes.Replace(accepted, []byte(`"status":"accepted"`), []byte(`"status":null`), 1), false},
		{"empty status", 202, change("status", ""), false},
		{"standalone missing status", 202, changeIn(standalone, "status", nil), false},
		{"boundary", 202, fit, true},
		{"oversize", 202, append(bytes.Clone(fit), ' '), false},
		{"missing", 202, nil, false},
		{"empty object", 202, []byte("{}"), false},
		{"truncated", 202, accepted[:len(accepted)-1], false},
		{"extra document", 202, append(bytes.Clone(accepted), []byte("{}")...), false},
		{"missing range start", 202, change("seq_start", nil), false},
		{"other start", 202, change("seq_start", 9), false},
		{"other end", 202, change("seq_end", 12), false},
		{"other batch", 202, change("batch_id", "other-batch"), false},
		{"other digest", 202, change("envelope_hash", testHash("other")), false},
		{"other status", 202, change("status", "pending"), false},
		{"missing time", 202, change("accepted_at", nil), false},
		{"zero time", 202, change("accepted_at", time.Time{}), false},
		{"mixed shapes", 202, change("canonical_hash", testHash("other")), false},
		{"standalone other ID", 202, bytes.Replace(standalone, []byte("ack-batch"), []byte("other"), 1), false},
		{"standalone other digest", 202, bytes.Replace(standalone, []byte("canonical_hash\":\""), []byte("canonical_hash\":\"x"), 1), false},
		{"duplicate field", 202, append([]byte("{\"status\":\"accepted\","), accepted[1:]...), false},
		{"not accepted", 200, accepted, false},
		{"no content", 204, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, q, metrics := newAckTransport(t, tc.code, bytes.NewReader(tc.body))
			if _, err := q.Enqueue(b); err != nil {
				t.Fatal(err)
			}
			err := tr.DeliverOnce(t.Context())
			if tc.ok {
				if err != nil || metrics.lastStats != (Stats{}) || metrics.delivery["success:success"] != 1 {
					t.Fatalf("unrecognized success: %v, %+v", err, metrics)
				}
				return
			}
			if err == nil || metrics.lastStats != (Stats{Pending: 1}) || metrics.delivery["retry:ack_unconfirmed"] != 1 {
				t.Fatalf("unconfirmed receipt: %v, %+v", err, metrics)
			}
			if strings.Contains(err.Error(), b.Envelope.BatchID) || strings.Contains(err.Error(), "other-batch") {
				t.Fatal("diagnostic included identifying data")
			}
		})
	}
}

func newAckTransport(t *testing.T, code int, body io.Reader) (*Transport, *Queue, *transportMetricsRecorder) {
	t.Helper()
	q := openTestQueue(t, Config{})
	metrics := &transportMetricsRecorder{}
	client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
		_ = r.Body.Close()
		return &http.Response{StatusCode: code, Body: io.NopCloser(body)}, nil
	})}
	tr, err := NewTransport(TransportConfig{BaseURL: "https://collector.example", Client: client, Queue: q, Metrics: metrics})
	if err != nil {
		t.Fatal(err)
	}
	return tr, q, metrics
}

func TestTransportAckReadFailure(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	b := signedTestBatch(t, "interrupted", priv)
	data := auditAckBody(t, b.Envelope, "accepted", false)
	body := io.MultiReader(bytes.NewReader(data), iotest.ErrReader(io.ErrUnexpectedEOF))
	tr, q, metrics := newAckTransport(t, http.StatusAccepted, body)
	if _, err := q.Enqueue(b); err != nil {
		t.Fatal(err)
	}
	if err := tr.DeliverOnce(t.Context()); err == nil || metrics.lastStats != (Stats{Pending: 1}) {
		t.Fatalf("incomplete response acknowledged: %v, %+v", err, metrics)
	}
}

func TestAuditAckRequiresBothZeroBounds(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	b := signedTestBatch(t, "first", priv)
	env := b.Envelope
	env.SeqStart, env.SeqEnd = 0, 0
	env.Chain.SeqStart, env.Chain.SeqEnd, env.Chain.CheckpointSeq = 0, 0, 0
	env.Signatures = nil
	b.Envelope, err = SignEnvelope(env, "audit-key-1", priv)
	if err != nil {
		t.Fatal(err)
	}
	data := auditAckBody(t, b.Envelope, "accepted", false)
	if !b.confirmedDelivery(data) {
		t.Fatal("valid zero range rejected")
	}
	for _, key := range []string{"seq_start", "seq_end"} {
		field := []byte(`"` + key + `":0`)
		for _, replacement := range []string{"null", "1"} {
			changed := bytes.Replace(data, field, []byte(`"`+key+`":`+replacement), 1)
			if b.confirmedDelivery(changed) {
				t.Fatalf("accepted %s=%s", key, replacement)
			}
		}
		if b.confirmedDelivery(bytes.Replace(data, append(field, ','), nil, 1)) {
			t.Fatalf("accepted missing %s", key)
		}
	}
}

func TestTransportUnconfirmedCeilingAndCancellation(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	b := signedTestBatch(t, "unconfirmed", priv)
	for _, cancelDuringRead := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		q := openTestQueue(t, Config{})
		if _, err := q.Enqueue(b); err != nil {
			cancel()
			t.Fatal(err)
		}
		client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
			_ = r.Body.Close()
			if cancelDuringRead {
				cancel()
			}
			return &http.Response{StatusCode: http.StatusAccepted, Body: http.NoBody}, nil
		})}
		tr, err := NewTransport(TransportConfig{BaseURL: "https://collector.example", Queue: q, Client: client, MaxDeliveryAttempts: 1})
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		err = tr.DeliverOnce(ctx)
		cancel()
		if err == nil {
			t.Fatal("missing acknowledgment counted as delivered")
		}
		if cancelDuringRead {
			assertStats(t, q, Stats{Pending: 1})
			lease, err := q.Claim()
			if err != nil || lease.RetryCount != 0 {
				t.Fatalf("shutdown consumed an attempt: %v", err)
			}
		} else {
			assertStats(t, q, Stats{Dead: 1})
		}
	}
}

func TestTransportAckStatusAccounting(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	b := signedTestBatch(t, "status", priv)
	for _, code := range []int{408, 425, 429, 500, 503, 409, 422} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			tr, q, metrics := newAckTransport(t, code, bytes.NewReader(auditAckBody(t, b.Envelope, "accepted", false)))
			if _, err := q.Enqueue(b); err != nil {
				t.Fatal(err)
			}
			want := Stats{Pending: 1}
			if code == 409 || code == 422 {
				want = Stats{Dead: 1}
			}
			if err := tr.DeliverOnce(t.Context()); err == nil || metrics.lastStats != want {
				t.Fatalf("status %d: %v, %+v", code, err, metrics)
			}
		})
	}
}

func TestTransportConfirmedAfterRestart(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Dir: t.TempDir()}
	q, err := testOpen(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.Close() }()
	b := signedTestBatch(t, "restart", priv)
	if _, err := q.Enqueue(b); err != nil {
		t.Fatal(err)
	}
	var original []byte
	attempts := 0
	client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
		defer func() { _ = r.Body.Close() }()
		data, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		attempts++
		if attempts == 1 {
			original = data
			return &http.Response{StatusCode: http.StatusAccepted, Body: http.NoBody}, nil
		}
		if !bytes.Equal(original, data) {
			t.Fatal("retry changed the upload")
		}
		body := auditAckBody(t, b.Envelope, "duplicate", false)
		return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}
	deliver := func(q *Queue) error {
		tr, err := NewTransport(TransportConfig{BaseURL: "https://collector.example", Client: client, Queue: q})
		if err != nil {
			t.Fatal(err)
		}
		return tr.DeliverOnce(t.Context())
	}
	if err := deliver(q); err == nil {
		t.Fatal("empty acknowledgment cleared the record")
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := testOpen(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	if err := deliver(reopened); err != nil {
		t.Fatal(err)
	}
	if stats, err := reopened.Stats(); err != nil || stats != (Stats{}) || attempts != 2 {
		t.Fatalf("after duplicate: %v, %+v, %d requests", err, stats, attempts)
	}
}
