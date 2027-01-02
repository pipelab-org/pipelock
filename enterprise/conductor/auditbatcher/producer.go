//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package auditbatcher

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

const (
	defaultProducerBuffer                = 4096
	defaultAppliedStateHeartbeatInterval = time.Minute
	defaultAppliedStateHeartbeatTimeout  = 5 * time.Second
	maxActiveRecorderNamespaces          = 1024

	actionReceiptEntryType = "action_receipt"
	checkpointEntryType    = "checkpoint"

	producerDropChannelFull       = "producer_channel_full"
	producerDropEnqueueError      = "enqueue_error"
	producerDropInvalidCheckpoint = "invalid_checkpoint"
	producerDropNamespaceCapacity = "namespace_capacity"
	producerDropPayloadTooLarge   = "payload_too_large"
	producerDropQueueFull         = "queue_full"
	producerDropSequenceGap       = "producer_sequence_gap"
	producerDropShutdownPartial   = "shutdown_without_checkpoint"
)

// Carry abandoned spans on the next observation. A full channel must not
// lose the notice or apply it ahead of a checkpoint already in the channel.
type recorderObservation struct {
	entry     recorder.Entry
	abandoned map[string]bool // true only for a permanently retired session
}

// Producer observes locally written recorder entries and turns checkpoint
// spans into signed Conductor audit batches. It is intentionally outside
// emit.Emitter: enqueue failures need durable drop accounting rather than
// fire-and-forget sink behavior.
type Producer struct {
	queue                 *Queue
	metrics               MetricsSink
	orgID                 string
	fleetID               string
	instanceID            string
	auditSignerKeyID      string
	recorderKeyID         string
	followerPubHex        string
	auditSigner           ed25519.PrivateKey
	auditPartner          *pqsig.PrivateKey
	now                   func() time.Time
	entries               chan recorderObservation
	done                  chan struct{}
	closeOnce             sync.Once
	sendMu                sync.Mutex
	abandoned             map[string]bool
	closed                atomic.Bool
	dropMu                sync.Mutex
	dropped               map[string]uint64
	previousSegmentTails  map[string]string
	emitAppliedState      bool
	emitStateHeartbeat    bool
	appliedStateProvider  func() (conductor.FollowerAppliedState, bool)
	appliedStateHeartbeat func(context.Context) error
	heartbeatInterval     time.Duration
	heartbeatTimeout      time.Duration
	heartbeatContext      context.Context
	heartbeatCancel       context.CancelFunc
	heartbeatStop         chan struct{}
	heartbeatDone         chan struct{}
}

type ProducerConfig struct {
	Queue             *Queue
	Metrics           MetricsSink
	OrgID             string
	FleetID           string
	InstanceID        string
	AuditSignerKeyID  string
	RecorderKeyID     string
	AuditSigner       ed25519.PrivateKey
	AuditPartner      *pqsig.PrivateKey
	RecorderPublicKey ed25519.PublicKey
	BufferSize        int
	Now               func() time.Time

	// EmitAppliedState gates whether each signed batch carries a
	// FollowerAppliedState statement. It must only be true when capability
	// negotiation confirmed the conductor accepts audit-envelope schema v2 (see
	// conductor.AuditEnvelopeSchemaVersion); against a v1 conductor it stays
	// false so the wire form is byte-identical to v1 and passes the conductor's
	// strict unknown-field decoder. Default false = do not emit (fail-safe).
	EmitAppliedState bool
	// EmitAppliedStateHeartbeat enables the recorder-independent heartbeat
	// scheduler. The callback remains responsible for capability negotiation
	// before it emits any v3 request, allowing a failed startup handshake to be
	// retried without weakening wire compatibility with older conductors.
	EmitAppliedStateHeartbeat bool
	// AppliedStateProvider supplies the current applied-state snapshot when
	// EmitAppliedState is true. It is a callback so the producer stays decoupled
	// from applycache/policysync; returning ok=false leaves applied-state off
	// the batch (best-effort) while the batch itself still flows.
	AppliedStateProvider func() (conductor.FollowerAppliedState, bool)
	// AppliedStateHeartbeat sends a recorder-independent signed state update.
	// It runs periodically only when EmitAppliedStateHeartbeat is enabled. Failures
	// are best-effort: the next interval retries negotiation or emission with a
	// fresh statement.
	AppliedStateHeartbeat func(context.Context) error
	HeartbeatInterval     time.Duration
}

func NewProducer(cfg ProducerConfig) (*Producer, error) {
	if cfg.Queue == nil {
		return nil, errors.New("auditbatcher: producer queue required")
	}
	if len(cfg.AuditSigner) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("auditbatcher: producer private key length=%d want=%d", len(cfg.AuditSigner), ed25519.PrivateKeySize)
	}
	if len(cfg.RecorderPublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("auditbatcher: recorder public key length=%d want=%d", len(cfg.RecorderPublicKey), ed25519.PublicKeySize)
	}
	for _, id := range []struct {
		field string
		value string
	}{
		{field: "org_id", value: cfg.OrgID},
		{field: "fleet_id", value: cfg.FleetID},
		{field: "instance_id", value: cfg.InstanceID},
		{field: "audit_signer_key_id", value: cfg.AuditSignerKeyID},
		{field: "recorder_key_id", value: cfg.RecorderKeyID},
	} {
		if err := validateProducerIdentifier(id.field, id.value); err != nil {
			return nil, err
		}
	}
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = defaultProducerBuffer
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = defaultAppliedStateHeartbeatInterval
	}
	heartbeatContext, heartbeatCancel := context.WithCancel(context.Background())
	p := &Producer{
		queue:                 cfg.Queue,
		metrics:               cfg.Metrics,
		orgID:                 cfg.OrgID,
		fleetID:               cfg.FleetID,
		instanceID:            cfg.InstanceID,
		auditSignerKeyID:      cfg.AuditSignerKeyID,
		recorderKeyID:         cfg.RecorderKeyID,
		followerPubHex:        hex.EncodeToString(cfg.RecorderPublicKey),
		auditSigner:           append(ed25519.PrivateKey(nil), cfg.AuditSigner...),
		auditPartner:          cfg.AuditPartner,
		now:                   cfg.Now,
		entries:               make(chan recorderObservation, cfg.BufferSize),
		done:                  make(chan struct{}),
		dropped:               map[string]uint64{},
		previousSegmentTails:  map[string]string{},
		emitAppliedState:      cfg.EmitAppliedState,
		emitStateHeartbeat:    cfg.EmitAppliedStateHeartbeat,
		appliedStateProvider:  cfg.AppliedStateProvider,
		appliedStateHeartbeat: cfg.AppliedStateHeartbeat,
		heartbeatInterval:     cfg.HeartbeatInterval,
		heartbeatTimeout:      defaultAppliedStateHeartbeatTimeout,
		heartbeatContext:      heartbeatContext,
		heartbeatCancel:       heartbeatCancel,
		heartbeatStop:         make(chan struct{}),
		heartbeatDone:         make(chan struct{}),
	}
	go p.run()
	go p.runAppliedStateHeartbeat()
	return p, nil
}

// CheckpointByteLimit targets spans that fit both default receivers after
// base64 encoding. A single entry and its checkpoint can exceed the target
// and still reach Conductor, which accepts a larger HTTP request.
func (p *Producer) CheckpointByteLimit() int {
	if p == nil || p.queue == nil {
		return 0
	}
	return min(p.payloadLimit(), base64.StdEncoding.DecodedLen(conductor.AuditEncodedPayloadBudget))
}

func (p *Producer) payloadLimit() int {
	return int(min(p.queue.maxPayloadBytes, conductor.MaxAuditPayloadBytes))
}

// ObserveRecorderEntry accepts a post-flush recorder entry without blocking
// enforcement. If the producer falls behind, dropped action receipts are
// accounted in the next successfully enqueued signed batch.
func (p *Producer) ObserveRecorderEntry(entry recorder.Entry) {
	if p == nil || p.closed.Load() {
		return
	}
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	if p.closed.Load() {
		return
	}
	select {
	case p.entries <- recorderObservation{entry: entry, abandoned: p.abandoned}:
		p.abandoned = nil
	default:
		p.drop(producerDropChannelFull, droppedActionReceiptCount([]recorder.Entry{entry}))
	}
}

// ObserveAbandonedSpan retires only the named recorder v2 session's pending
// entries. The recorder sends this notice after the corresponding entries
// and never sends an unconfirmed durable write to the observer.
func (p *Producer) ObserveAbandonedSpan(session string) {
	p.abandon(session, false)
}

// ObserveRetiredSession follows the last entry of a damaged run once the
// recorder has switched to its successor. No further entry can use this run.
func (p *Producer) ObserveRetiredSession(session string) {
	p.abandon(session, true)
}

func (p *Producer) abandon(session string, retired bool) {
	if p == nil || p.closed.Load() {
		return
	}
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	if p.closed.Load() {
		return
	}
	if p.abandoned == nil {
		p.abandoned = make(map[string]bool)
	}
	key := legacySessionKey(session)
	if _, known := p.abandoned[key]; !known && len(p.abandoned) >= maxActiveRecorderNamespaces {
		p.drop(producerDropNamespaceCapacity, 0)
		return
	}
	p.abandoned[key] = retired || p.abandoned[key]
}

func (p *Producer) Close() error {
	if p == nil {
		return nil
	}
	p.closeOnce.Do(func() {
		p.sendMu.Lock()
		defer p.sendMu.Unlock()
		p.closed.Store(true)
		p.heartbeatCancel()
		close(p.heartbeatStop)
		close(p.entries)
		<-p.done
		<-p.heartbeatDone
	})
	return nil
}

func (p *Producer) runAppliedStateHeartbeat() {
	defer close(p.heartbeatDone)
	if !p.emitStateHeartbeat || p.appliedStateHeartbeat == nil {
		return
	}
	ticker := time.NewTicker(p.heartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(p.heartbeatContext, p.heartbeatTimeout)
			result := make(chan error, 1)
			go func() {
				result <- p.appliedStateHeartbeat(ctx)
			}()
			select {
			case err := <-result:
				_ = err // heartbeat failures are best effort and retry next interval
				cancel()
			case <-ctx.Done():
				cancel()
				select {
				case err := <-result:
					_ = err // the timed-out heartbeat has finished
					continue
				case <-p.heartbeatContext.Done():
					return
				}
			}
		case <-p.heartbeatStop:
			return
		}
	}
}

func (p *Producer) run() {
	defer close(p.done)
	pending := make(map[string][]recorder.Entry)
	blocked := make(map[string]bool)
	knownNamespaces := make(map[string]struct{})
	for observation := range p.entries {
		for key, retired := range observation.abandoned {
			if prior := pending[key]; len(prior) > 0 {
				p.drop(producerDropSequenceGap, droppedActionReceiptCount(prior))
				delete(pending, key)
			}
			if retired {
				delete(knownNamespaces, key)
				delete(blocked, key)
				delete(p.previousSegmentTails, key)
			}
		}
		entry := observation.entry
		key := recorderNamespaceKey(entry)
		if !admitRecorderNamespace(knownNamespaces, key) {
			p.drop(producerDropNamespaceCapacity, droppedActionReceiptCount([]recorder.Entry{entry}))
			continue
		}
		if blocked[key] {
			p.drop(producerDropInvalidCheckpoint, droppedActionReceiptCount([]recorder.Entry{entry}))
			continue
		}
		if !conductor.IsSupportedAuditEntryVersion(entry.Version) || recorder.ValidateEntrySchema(entry) != nil {
			p.drop(producerDropInvalidCheckpoint, droppedActionReceiptCount(append(pending[key], entry)))
			delete(pending, key)
			blocked[key] = true
			continue
		}
		chainPending := pending[key]
		if len(chainPending) > 0 && entry.Sequence != chainPending[len(chainPending)-1].Sequence+1 {
			p.drop(producerDropSequenceGap, droppedActionReceiptCount(chainPending))
			chainPending = nil
		}
		chainPending = append(chainPending, entry)
		pending[key] = chainPending
		if entry.Type != checkpointEntryType {
			continue
		}
		// enqueueSegment records its own drop accounting and metrics at
		// each failure site, so the returned error is informational only.
		_ = p.enqueueSegment(chainPending)
		if p.previousSegmentTails[key] != entry.Hash {
			blocked[key] = true
		}
		delete(pending, key)
	}
	for _, chainPending := range pending {
		p.drop(producerDropShutdownPartial, droppedActionReceiptCount(chainPending))
	}
}

func admitRecorderNamespace(known map[string]struct{}, key string) bool {
	if _, ok := known[key]; ok {
		return true
	}
	if len(known) >= maxActiveRecorderNamespaces {
		return false
	}
	known[key] = struct{}{}
	return true
}

func (p *Producer) enqueueSegment(entries []recorder.Entry) error {
	if len(entries) == 0 {
		return nil
	}
	checkpoint := entries[len(entries)-1]
	if checkpoint.Type != checkpointEntryType {
		return nil
	}
	// The recorder committed this checkpoint to its local hash chain before
	// we observed it, so advance the chain tail unconditionally - even on a
	// drop. The next segment's PreviousSegmentTail must reflect the true
	// local chain; drops are accounted separately in DroppedAccounting. If a
	// drop path left the tail un-advanced, the next segment would claim
	// continuity across a checkpoint the recorder actually wrote, and a
	// verifier replaying the local recorder file would reject the chain.
	if !homogeneousRecorderNamespace(entries) {
		droppedActions := droppedActionReceiptCount(entries)
		p.drop(producerDropInvalidCheckpoint, droppedActions)
		return fmt.Errorf("%s: recorder entry version or namespace changed within segment", producerDropInvalidCheckpoint)
	}
	droppedActions := droppedActionReceiptCount(entries)
	cp, err := checkpointDetail(checkpoint)
	if err != nil {
		p.drop(producerDropInvalidCheckpoint, droppedActions)
		return fmt.Errorf("%s: %w", producerDropInvalidCheckpoint, err)
	}
	key := recorderNamespaceKey(checkpoint)
	defer func() { p.previousSegmentTails[key] = checkpoint.Hash }()
	payload, err := marshalEntriesJSONL(entries)
	if err != nil {
		p.drop(producerDropEnqueueError, droppedActions)
		return fmt.Errorf("%s: %w", producerDropEnqueueError, err)
	}
	if limit := p.payloadLimit(); len(payload) > limit {
		p.drop(producerDropPayloadTooLarge, droppedActions)
		return fmt.Errorf("%s: payload=%d max=%d", producerDropPayloadTooLarge, len(payload), limit)
	}
	includedDrops := p.droppedAccounting()
	envelope := p.envelope(entries, checkpoint, cp, payload, includedDrops, p.previousSegmentTails[key])
	signed, err := SignEnvelopeWithPartner(envelope, p.auditSignerKeyID, p.auditSigner, p.auditPartner)
	if err != nil {
		p.drop(producerDropEnqueueError, droppedActions)
		return fmt.Errorf("%s: %w", producerDropEnqueueError, err)
	}
	_, err = p.queue.Enqueue(Batch{Envelope: signed, Payload: payload})
	if err != nil && !errors.Is(err, errWriteInstalled) {
		reason := producerDropEnqueueError
		if errors.Is(err, ErrQueueFull) {
			reason = producerDropQueueFull
		}
		p.drop(reason, droppedActions)
		return fmt.Errorf("%s: %w", reason, err)
	}
	// An installed but unsynced batch is claimable and carries these
	// drops. Reporting its actions or the same earlier drops again would
	// overstate loss. Claim must sync the move before issuing a lease.
	p.releaseDropped(includedDrops)
	if err != nil && p.metrics != nil {
		p.metrics.RecordConductorAuditDelivery(deliveryOutcomeRetry, "enqueue_sync")
	}
	p.queue.recordQueue(p.metrics)
	return err
}

func homogeneousRecorderNamespace(entries []recorder.Entry) bool {
	if len(entries) == 0 {
		return true
	}
	first := entries[0]
	for _, entry := range entries[1:] {
		if entry.Version != first.Version || entry.SessionID != first.SessionID || entry.ChainKind != first.ChainKind || entry.WriterInstanceID != first.WriterInstanceID {
			return false
		}
	}
	return true
}

func (p *Producer) envelope(entries []recorder.Entry, checkpoint recorder.Entry, cp recorder.CheckpointDetail, payload []byte, dropped conductor.DroppedAccounting, previousSegmentTail string) conductor.AuditBatchEnvelope {
	sum := sha256.Sum256(payload)
	env := conductor.AuditBatchEnvelope{
		SchemaVersion:      conductor.SchemaVersion,
		BatchID:            p.nextBatchID(),
		OrgID:              p.orgID,
		FleetID:            p.fleetID,
		InstanceID:         p.instanceID,
		AuditSchemaVersion: entries[0].Version,
		EmittedAt:          p.now().UTC(),
		SeqStart:           entries[0].Sequence,
		SeqEnd:             checkpoint.Sequence,
		EventCount:         uint64(len(entries)),
		PayloadSHA256:      hex.EncodeToString(sum[:]),
		PayloadBytes:       uint64(len(payload)),
		Dropped:            dropped,
		Chain: conductor.EvidenceChain{
			EntryVersion:           entries[0].Version,
			SessionID:              namespacedSessionID(entries[0]),
			ChainKind:              entries[0].ChainKind,
			WriterInstanceID:       entries[0].WriterInstanceID,
			SegmentID:              segmentID(entries[0], checkpoint.Sequence),
			SeqStart:               entries[0].Sequence,
			SeqEnd:                 checkpoint.Sequence,
			PreviousSegmentTail:    previousSegmentTail,
			SegmentHeadHash:        entries[0].Hash,
			SegmentTailHash:        checkpoint.Hash,
			CheckpointSeq:          checkpoint.Sequence,
			CheckpointHash:         checkpoint.Hash,
			CheckpointSignature:    ed25519SignatureString(cp.Signature),
			CheckpointSignerKeyID:  p.recorderKeyID,
			FollowerRecorderKeyID:  p.recorderKeyID,
			FollowerRecorderPubHex: p.followerPubHex,
		},
	}
	// Attach the signed applied-state only when the negotiated conductor
	// audit-envelope schema allows it (emitAppliedState) AND a provider is
	// wired. A provider ok=false leaves it off (best-effort); the pointer stays
	// nil so the canonical preimage is v1-identical. ObservedAt is stamped here
	// if the provider left it zero, so the field always satisfies Validate.
	if p.emitAppliedState && p.appliedStateProvider != nil {
		if state, ok := p.appliedStateProvider(); ok {
			if state.ObservedAt.IsZero() {
				state.ObservedAt = p.now().UTC()
			}
			env.AppliedState = &state
		}
	}
	return env
}

func legacySessionKey(session string) string {
	return "legacy\x00" + session
}

func recorderNamespaceKey(entry recorder.Entry) string {
	if entry.Version == 1 || entry.Version == 2 {
		// Each receipt shard has its own sequence and checkpoint chain.
		// A v2 envelope omits the session ID, but the entries carry it.
		// A refused v1 entry still blocks its legacy session.
		return legacySessionKey(entry.SessionID)
	}
	return fmt.Sprintf("v%d\x00%s\x00%s\x00%s", entry.Version, entry.SessionID, entry.ChainKind, entry.WriterInstanceID)
}

func namespacedSessionID(entry recorder.Entry) string {
	if recorder.EntryVersionHasNamespace(entry.Version) {
		return entry.SessionID
	}
	return ""
}

func (p *Producer) nextBatchID() string {
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return fmt.Sprintf("audit-%020d", p.now().UTC().UnixNano())
	}
	return fmt.Sprintf("audit-%020d-%s", p.now().UTC().UnixNano(), hex.EncodeToString(random[:]))
}

func droppedActionReceiptCount(entries []recorder.Entry) uint64 {
	var count uint64
	for _, entry := range entries {
		if entry.Type == actionReceiptEntryType {
			count++
		}
	}
	return count
}

// The metric counts drop events, including a lost decision or checkpoint.
// Only dropped action receipts contribute to the next signed action count.
func (p *Producer) drop(reason string, count uint64) {
	p.addDropped(reason, count)
	p.recordDropMetric(reason)
}

func (p *Producer) addDropped(reason string, count uint64) {
	if count == 0 {
		return
	}
	reason = normalizeAccountingReason(reason)
	p.dropMu.Lock()
	defer p.dropMu.Unlock()
	p.dropped[reason] += count
}

func (p *Producer) droppedAccounting() conductor.DroppedAccounting {
	p.dropMu.Lock()
	defer p.dropMu.Unlock()
	if len(p.dropped) == 0 {
		return conductor.DroppedAccounting{}
	}
	reasons := make([]string, 0, len(p.dropped))
	for reason := range p.dropped {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	out := conductor.DroppedAccounting{Reasons: make([]conductor.DroppedReason, 0, len(reasons))}
	for _, reason := range reasons {
		count := p.dropped[reason]
		out.Count += count
		out.Reasons = append(out.Reasons, conductor.DroppedReason{Reason: reason, Count: count})
	}
	return out
}

func (p *Producer) releaseDropped(included conductor.DroppedAccounting) {
	if included.Count == 0 {
		return
	}
	p.dropMu.Lock()
	defer p.dropMu.Unlock()
	for _, reason := range included.Reasons {
		current := p.dropped[reason.Reason]
		if current <= reason.Count {
			delete(p.dropped, reason.Reason)
			continue
		}
		p.dropped[reason.Reason] = current - reason.Count
	}
}

func (p *Producer) recordDropMetric(reason string) {
	if p.metrics != nil {
		p.metrics.RecordConductorAuditDelivery(deliveryOutcomeDrop, normalizeAccountingReason(reason))
	}
}

func marshalEntriesJSONL(entries []recorder.Entry) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, entry := range entries {
		if err := enc.Encode(entry); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

func checkpointDetail(entry recorder.Entry) (recorder.CheckpointDetail, error) {
	data, err := json.Marshal(entry.Detail)
	if err != nil {
		return recorder.CheckpointDetail{}, err
	}
	var detail recorder.CheckpointDetail
	if err := json.Unmarshal(data, &detail); err != nil {
		return recorder.CheckpointDetail{}, err
	}
	if strings.TrimSpace(detail.Signature) == "" {
		return recorder.CheckpointDetail{}, errors.New("checkpoint signature required")
	}
	return detail, nil
}

func ed25519SignatureString(hexSig string) string {
	if strings.HasPrefix(hexSig, conductor.SignaturePrefixEd25519) {
		return hexSig
	}
	return conductor.SignaturePrefixEd25519 + hexSig
}

func segmentID(entry recorder.Entry, end uint64) string {
	sessionID := entry.SessionID
	if sessionID == "" {
		sessionID = "recorder"
	}
	prefix := "segment-" + safeSegmentPart(sessionID)
	if recorder.EntryVersionHasNamespace(entry.Version) {
		namespace := sha256.Sum256([]byte(sessionID + "\x00" + entry.ChainKind + "\x00" + entry.WriterInstanceID))
		prefix += "-" + hex.EncodeToString(namespace[:8])
	}
	return fmt.Sprintf("%s-%020d-%020d", prefix, entry.Sequence, end)
}

func safeSegmentPart(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '_' || r == '-' || r == '.' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "recorder"
	}
	return b.String()
}

func validateProducerIdentifier(field, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("auditbatcher: producer %s required", field)
	}
	if len(value) > conductor.MaxIDBytes {
		return fmt.Errorf("auditbatcher: producer %s length=%d max=%d", field, len(value), conductor.MaxIDBytes)
	}
	for i, r := range value {
		if r != '_' && r != '-' && r != '.' && (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') {
			return fmt.Errorf("auditbatcher: producer %s contains invalid character %q", field, r)
		}
		if i == 0 && (r == '_' || r == '-' || r == '.') {
			return fmt.Errorf("auditbatcher: producer %s must start with an ASCII letter or digit", field)
		}
	}
	return nil
}
