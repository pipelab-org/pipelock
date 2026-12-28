//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package auditbatcher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor"
)

const (
	AuditBatchesPath         = conductor.AuditBatchesPath
	defaultTransportDelay    = time.Second
	maxTransportErrorSnippet = 1024

	// defaultMaxDeliveryAttempts caps how many times a single audit batch may
	// be attempted before it is dead-lettered instead of released for another
	// retry. Without a ceiling a permanently-failing (e.g. 5xx) poison batch
	// sits at the FIFO head forever and starves every batch behind it. The
	// dead-letter is a durable, operator-inspectable quarantine - never a
	// silent discard - so audit loss is surfaced via queue_dead + the
	// max_retries drop reason. Operator knob deferred: this ships as a default
	// constant; TransportConfig.MaxDeliveryAttempts allows runtime override
	// without yet wiring a YAML config field.
	defaultMaxDeliveryAttempts = 10
)

const (
	deliveryOutcomeSuccess = "success"
	deliveryOutcomeRetry   = "retry"
	deliveryOutcomeDrop    = "drop"

	deliveryReasonNetwork     = "network_error"
	deliveryReasonUnconfirmed = "ack_unconfirmed"
	deliveryReasonClientError = "http_client_error"
	deliveryReasonRateLimited = "http_rate_limited"
	deliveryReasonServerError = "http_server_error"

	// dropReasonMaxRetries stamps a batch that exhausted the delivery-attempt
	// ceiling. It is the only drop reason produced from the otherwise-retryable
	// path; all other drops come from terminal 4xx/marshal/request errors.
	dropReasonMaxRetries = "max_retries"
)

// HTTPDoer is the narrow boundary between the durable queue and Conductor.
// Runtime wiring must pass a dedicated mTLS-capable client; this package never
// constructs or falls back to a default network client.
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// MetricsSink records transport observability without coupling this package to
// the Prometheus implementation.
type MetricsSink interface {
	RecordConductorAuditQueue(stats Stats)
	RecordConductorAuditDelivery(outcome, reason string)
}

type TransportConfig struct {
	BaseURL    string
	Client     HTTPDoer
	Queue      *Queue
	Metrics    MetricsSink
	RetryDelay time.Duration
	EmptyDelay time.Duration
	// MaxDeliveryAttempts caps total delivery attempts per batch before
	// dead-lettering. <= 0 uses defaultMaxDeliveryAttempts.
	MaxDeliveryAttempts int
}

type Transport struct {
	endpoint     string
	client       HTTPDoer
	queue        *Queue
	metrics      MetricsSink
	retryDelay   time.Duration
	emptyDelay   time.Duration
	maxAttempts  uint64
	paceOutages  bool
	deliveryOnce sync.Once
	delivery     chan struct{}
	settleMu     sync.Mutex
	unfinished   []*settlement
}

type batchUpload struct {
	Envelope conductor.AuditBatchEnvelope `json:"envelope"`
	Payload  []byte                       `json:"payload"`
}

type deliveryResult struct {
	outcome       string
	reason        string
	err           error
	agedRejection bool
	resumed       bool      // an earlier attempt, finished by this call
	outage        bool      // connection failure or unavailable gateway
	retryAt       time.Time // earliest next attempt after an outage
	spaceDeferred bool      // unfinished retry/drop hit out-of-space; claiming another batch may free space
}

func NewTransport(cfg TransportConfig) (*Transport, error) {
	if cfg.Queue == nil {
		return nil, errors.New("auditbatcher: transport queue required")
	}
	if cfg.Client == nil {
		return nil, errors.New("auditbatcher: transport http client required")
	}
	endpoint, err := auditEndpoint(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	paceOutages := cfg.RetryDelay <= 0 && cfg.MaxDeliveryAttempts <= 0
	if cfg.RetryDelay <= 0 {
		cfg.RetryDelay = defaultTransportDelay
	}
	if cfg.EmptyDelay <= 0 {
		cfg.EmptyDelay = defaultTransportDelay
	}
	maxAttempts := uint64(defaultMaxDeliveryAttempts)
	if cfg.MaxDeliveryAttempts > 0 {
		maxAttempts = uint64(cfg.MaxDeliveryAttempts)
	}
	return &Transport{
		endpoint:    endpoint,
		client:      cfg.Client,
		queue:       cfg.Queue,
		metrics:     cfg.Metrics,
		retryDelay:  cfg.RetryDelay,
		emptyDelay:  cfg.EmptyDelay,
		maxAttempts: maxAttempts,
		paceOutages: paceOutages,
	}, nil
}

// Run drains queued audit batches until ctx is cancelled. Delivery is
// fail-closed with respect to durability: retryable failures are released back
// to pending, terminal failures are dead-lettered, and network errors never
// delete a queue record.
func (t *Transport) Run(ctx context.Context) error {
	if t == nil {
		return errors.New("auditbatcher: nil transport")
	}
	if ctx == nil {
		return errors.New("auditbatcher: nil context")
	}
	// Keep the existing metrics interface usable by delivery-only sinks.
	if worker, ok := t.metrics.(interface{ SetConductorAuditWorkerRunning(bool) }); ok {
		worker.SetConductorAuditWorkerRunning(true)
		defer worker.SetConductorAuditWorkerRunning(false)
	}
	for {
		// An HTTP attempt can time out or be canceled independently of the
		// worker. Only the worker context ends the loop.
		if err := ctx.Err(); err != nil {
			return err
		}
		result := t.deliverOnce(ctx)
		switch {
		case result.err == nil || (result.outcome == deliveryOutcomeDrop && result.agedRejection) || (result.spaceDeferred && result.agedRejection):
			continue
		case t.paceOutages && result.outcome == deliveryOutcomeDrop && result.outage:
			// The failed batch already used its entire retry budget.
			// A further wait can expire the next batch in line.
			continue
		case errors.Is(result.err, ErrQueueEmpty):
			if !t.sleep(ctx, t.emptyDelay) {
				return ctx.Err()
			}
		default:
			if !t.sleep(ctx, max(t.retryDelay, time.Until(result.retryAt))) {
				return ctx.Err()
			}
		}
	}
}

// Drain delivers pending batches until the queue is empty or a delivery fails.
// It first finishes any earlier attempt whose local result was not saved.
// A terminally refused batch leaves the queue for the dead-letter directory, so
// Drain moves on to the batch behind it: a stale or conflicting head must not
// strand the fresh final batch. It also moves past a record it sets aside, and
// still reports the queue as incomplete. Retryable and other storage failures
// stop the drain. Unfinished work can remain in inflight/ until recovery.
// Call after Run has joined and the producer has closed. The caller owns
// the shutdown deadline. Failure keeps the normal retry and drop semantics.
func (t *Transport) Drain(ctx context.Context) error {
	if t == nil {
		return errors.New("auditbatcher: nil transport")
	}
	if ctx == nil {
		return errors.New("auditbatcher: nil context")
	}
	var refused error
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		result := t.deliverOnce(ctx)
		switch {
		case errors.Is(result.err, ErrQueueEmpty):
			return refused
		case errors.Is(result.err, errOnlySetAside):
			return errors.Join(refused, result.err)
		case errors.Is(result.err, errRecordSetAside):
			// That record is out of the way. Send the ones behind it.
		case result.resumed && result.outcome == deliveryOutcomeRetry:
			// That attempt predates this drain. Its batch is pending
			// again and can still be sent now.
		case result.outcome == deliveryOutcomeDrop && result.err != nil:
			if refused == nil {
				refused = result.err
			}
		case result.err != nil:
			return result.err
		}
	}
}

func (t *Transport) DeliverOnce(ctx context.Context) error {
	return t.deliverOnce(ctx).err
}

// deliverOnce reports the delivery outcome alongside the error so Drain can
// tell a record that left the queue (success, drop) from one that is still
// pending. The outcome is empty when the queue or its storage failed first.
func (t *Transport) deliverOnce(ctx context.Context) deliveryResult {
	if t == nil {
		return deliveryResult{err: errors.New("auditbatcher: nil transport")}
	}
	if ctx == nil {
		return deliveryResult{err: errors.New("auditbatcher: nil context")}
	}
	t.deliveryOnce.Do(func() { t.delivery = make(chan struct{}, 1) })
	// An uncontended caller can still finish a previous local disposition
	// after cancellation. A caller waiting for the worker can leave promptly.
	select {
	case t.delivery <- struct{}{}:
	default:
		select {
		case t.delivery <- struct{}{}:
		case <-ctx.Done():
			return deliveryResult{err: ctx.Err()}
		}
	}
	defer func() { <-t.delivery }()
	var spaceBlocked deliveryResult
	for {
		result, ok := t.finish(nil)
		if !ok {
			break
		}
		t.queue.recordQueue(t.metrics)
		if result.err != nil {
			if result.spaceDeferred {
				if ctx.Err() != nil {
					return result
				}
				spaceBlocked = result
				break
			}
			return result
		}
		if result.outcome != "" {
			return result
		}
		// A prior cancellation just returned the lease. Only a fresh
		// delivery can report success to this caller.
		if err := ctx.Err(); err != nil {
			return deliveryResult{err: err}
		}
	}
	if err := ctx.Err(); err != nil {
		return deliveryResult{err: err}
	}
	lease, err := t.queue.Claim()
	// Sample the lease before the network wait. A lone slow upload
	// otherwise looks pending until it has already left the queue.
	t.queue.recordQueue(t.metrics)
	if err != nil {
		if spaceBlocked.err != nil {
			if errors.Is(err, ErrQueueEmpty) {
				return spaceBlocked
			}
			if errors.Is(err, errOnlySetAside) {
				spaceBlocked.err = errors.Join(spaceBlocked.err, err)
				return spaceBlocked
			}
		}
		return t.queueError(err)
	}

	defer t.queue.recordQueue(t.metrics)
	result := t.send(ctx, lease.Batch)
	// Cancellation releases the lease without charging an attempt. Test
	// the ceiling before adding one so even a maximum counter cannot wrap.
	canceled := ctx.Err() != nil
	if result.outcome == deliveryOutcomeRetry && !canceled && t.maxAttempts > 0 && lease.RetryCount >= t.maxAttempts-1 {
		attempts := lease.RetryCount
		if attempts < ^uint64(0) {
			attempts++
		}
		result = deliveryResult{
			outcome: deliveryOutcomeDrop,
			reason:  dropReasonMaxRetries,
			outage:  result.outage,
			err:     fmt.Errorf("auditbatcher: dropping batch after %d delivery attempts: %w", attempts, result.err),
		}
	}
	if t.paceOutages && result.outcome == deliveryOutcomeRetry && result.outage && !canceled {
		result.retryAt = outageRetryAt(time.Now(), lease.Batch.Envelope.EmittedAt, lease.RetryCount)
	}
	change := leaseChange{id: lease.ID}
	switch result.outcome {
	case deliveryOutcomeSuccess:
	case deliveryOutcomeDrop:
		change.drop = true
		change.reason = normalizeAccountingReason(result.reason)
	case deliveryOutcomeRetry:
		if !canceled {
			change.reason = normalizeAccountingReason(result.reason)
		}
	default:
		return deliveryResult{err: fmt.Errorf("auditbatcher: unknown delivery outcome %q", result.outcome)}
	}
	result, _ = t.finish(&settlement{change: change, result: result})
	return result
}

// Keep the first reconnect quick. Spread the other attempts over the
// remaining default freshness window, leaving one retry interval for
// delivery. Bound any one wait even after a clock jump or mixed failures.
// Age only affects pacing. The receiver decides whether to accept a batch.
func outageRetryAt(now, emitted time.Time, retries uint64) time.Time {
	if retries == 0 || retries >= defaultMaxDeliveryAttempts-1 {
		return time.Time{}
	}
	const maxWait = conductor.DefaultAuditMaxSkew / (defaultMaxDeliveryAttempts - 2)
	remaining := emitted.Add(conductor.DefaultAuditMaxSkew - defaultTransportDelay).Sub(now)
	attempts := defaultMaxDeliveryAttempts - 1 - time.Duration(retries)
	return now.Add(min(maxWait, remaining/attempts))
}

// Only unfinished local dispositions are retained. A storage retry must
// not perform the HTTP upload again or charge a second delivery attempt.
type settlement struct {
	change  leaseChange
	result  deliveryResult
	noSpace bool
}

func allSpaceDeferred(unfinished []*settlement) bool {
	if len(unfinished) == 0 {
		return false
	}
	for _, s := range unfinished {
		if s.result.outcome == deliveryOutcomeSuccess || !s.noSpace || s.change.move.renamed {
			return false
		}
	}
	return true
}

// finish commits one outcome, or retries the oldest unfinished one when
// called without a new result. Run and the shutdown drain use one transport.
// Concurrent callers can each return a lease, but none can retry it twice.
func (t *Transport) finish(s *settlement) (deliveryResult, bool) {
	t.settleMu.Lock()
	resuming := s == nil
	if resuming {
		if len(t.unfinished) == 0 {
			t.settleMu.Unlock()
			return deliveryResult{}, false
		}
		s = t.unfinished[0]
	}
	var err error
	if s.result.outcome == deliveryOutcomeSuccess {
		err = t.queue.Ack(s.change.id)
	} else {
		err = t.queue.finishLease(&s.change)
	}
	if err != nil {
		setAside := errors.Is(err, errRecordSetAside)
		noSpace := isNoSpaceError(err) && !errors.Is(err, errWriteInstalled)
		s.noSpace = noSpace
		switch {
		case resuming && setAside:
			t.unfinished[0] = nil
			t.unfinished = t.unfinished[1:]
		case !resuming && !setAside:
			if s.result.outcome == deliveryOutcomeSuccess {
				t.unfinished = append([]*settlement{s}, t.unfinished...)
			} else {
				t.unfinished = append(t.unfinished, s)
			}
		}
		canSpaceDefer := noSpace && allSpaceDeferred(t.unfinished)
		t.settleMu.Unlock()
		res := t.queueError(err)
		if canSpaceDefer {
			if resuming {
				res.spaceDeferred = true
			} else if s.result.outcome == deliveryOutcomeDrop && s.result.agedRejection {
				res.spaceDeferred = true
				res.agedRejection = true
			}
		}
		return res, true
	}
	if resuming {
		t.unfinished[0] = nil
		t.unfinished = t.unfinished[1:]
	}
	t.settleMu.Unlock()
	t.recordDelivery(s.result.outcome, s.result.reason)
	// After a cancellation, a later drain can now take the released
	// lease without inheriting the earlier worker's canceled context.
	if resuming && s.result.outcome == deliveryOutcomeRetry && s.change.reason == "" {
		return deliveryResult{}, true
	}
	s.result.resumed = resuming
	return s.result, true
}

func (t *Transport) send(ctx context.Context, batch Batch) deliveryResult {
	body, err := json.Marshal(batchUpload(batch))
	if err != nil {
		return deliveryResult{outcome: deliveryOutcomeDrop, reason: "marshal_error", err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint, bytes.NewReader(body))
	if err != nil {
		return deliveryResult{outcome: deliveryOutcomeDrop, reason: "request_error", err: err}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	resp, err := t.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return deliveryResult{outcome: deliveryOutcomeRetry, reason: deliveryReasonNetwork, err: ctx.Err()}
		}
		return deliveryResult{outcome: deliveryOutcomeRetry, reason: deliveryReasonNetwork, err: err, outage: true}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAuditAckBytes+1))
		if err == nil && resp.StatusCode == http.StatusAccepted && batch.confirmedDelivery(raw) {
			return deliveryResult{outcome: deliveryOutcomeSuccess, reason: deliveryOutcomeSuccess}
		}
		// The receiver may already hold the batch. Preserve its signed
		// bytes for the normal retry and duplicate-confirmation path.
		return deliveryResult{outcome: deliveryOutcomeRetry, reason: deliveryReasonUnconfirmed, err: errUnconfirmedDelivery}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxTransportErrorSnippet))
	reason := statusReason(resp.StatusCode)
	err = fmt.Errorf("conductor audit batch upload status=%d", resp.StatusCode)
	if isRetryableStatus(resp.StatusCode) {
		// A gateway may answer immediately while the receiver is down.
		// Keep the HTTP reason for accounting. Other server failures can
		// be specific to this batch and retain the short retry interval.
		outage := resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout
		return deliveryResult{outcome: deliveryOutcomeRetry, reason: reason, err: err, outage: outage}
	}
	// Both receivers reject out-of-window uploads (400 or 422). Only
	// after a terminal response use the local age as a pacing hint.
	// Never skip an upload or infer the cause of the refusal. Waiting
	// one retry delay per old batch can expire fresh work behind it.
	// A receiver whose clock runs ahead can reject a whole backlog
	// before it looks expired here. Keep the first half of the window
	// throttled, then let the default worker catch up with new batches.
	waitThrough := conductor.DefaultAuditMaxSkew
	if t.paceOutages {
		waitThrough /= 2
	}
	aged := (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity) &&
		time.Since(batch.Envelope.EmittedAt) > waitThrough
	return deliveryResult{outcome: deliveryOutcomeDrop, reason: reason, err: err, agedRejection: aged}
}

func (t *Transport) sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// A directory sample can still succeed while a record is unreadable.
// Count each failed local operation separately from delivery outcomes.
// Empty polls and reminders about a record already set aside do no work.
func (t *Transport) queueError(err error) deliveryResult {
	if !errors.Is(err, ErrQueueEmpty) && !errors.Is(err, errOnlySetAside) {
		if observer, ok := t.metrics.(interface{ RecordConductorAuditQueueError() }); ok {
			observer.RecordConductorAuditQueueError()
		}
	}
	return deliveryResult{err: err}
}

func (t *Transport) recordDelivery(outcome, reason string) {
	if t.metrics != nil {
		t.metrics.RecordConductorAuditDelivery(outcome, normalizeAccountingReason(reason))
	}
}

func auditEndpoint(rawBaseURL string) (string, error) {
	if strings.TrimSpace(rawBaseURL) == "" {
		return "", errors.New("auditbatcher: conductor base URL required")
	}
	u, err := url.Parse(rawBaseURL)
	if err != nil {
		return "", fmt.Errorf("auditbatcher: parse conductor base URL: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return "", errors.New("auditbatcher: conductor base URL must be https with a host")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("auditbatcher: conductor base URL must not include userinfo, query, or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("auditbatcher: conductor base URL must not include a path component, got %q", u.Path)
	}
	u.Path = AuditBatchesPath
	return u.String(), nil
}

func isRetryableStatus(status int) bool {
	return status == http.StatusRequestTimeout ||
		status == http.StatusTooEarly ||
		status == http.StatusTooManyRequests ||
		status >= http.StatusInternalServerError
}

func statusReason(status int) string {
	switch {
	case status == http.StatusTooManyRequests:
		return deliveryReasonRateLimited
	case status >= http.StatusInternalServerError:
		return deliveryReasonServerError
	case status >= http.StatusBadRequest:
		return deliveryReasonClientError
	default:
		return fmt.Sprintf("http_status_%d", status)
	}
}
