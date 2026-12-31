// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package capture

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/escrow"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// dropSentinelInterval controls how many drops occur between sentinel entries
// written to the capture-meta recorder. A sentinel every 100 drops keeps the
// evidence chain aware of loss without flooding it.
const dropSentinelInterval = 100

// maxScannerSample is the maximum number of bytes stored in ScannerSample and
// WirePayloadSample fields. Keeps CaptureSummary compact while preserving
// enough context for human inspection and replay debugging.
const maxScannerSample = 256

// redactedPlaceholder replaces sensitive inline content when redaction is on.
// Exact payloads still reach the encrypted sidecar files.
const redactedPlaceholder = "[REDACTED]"

// metaSessionID is the fixed session identifier used for the capture-meta
// recorder that stores drop sentinel entries.
const metaSessionID = "capture-meta"

// dropReason is the reason string used in drop sentinel entries.
const dropReason = "backpressure"

const (
	actionClassSanitizedMissing      = "missing"
	actionClassSanitizedNormalized   = "normalized"
	actionClassSanitizedNonCanonical = "non_canonical"
)

// WriterConfig configures a capture Writer.
type WriterConfig struct {
	// RecorderConfig is the base config for per-session recorders.
	RecorderConfig recorder.Config
	// RedactFn is the DLP redaction function passed to per-session recorders.
	RedactFn recorder.RedactFunc
	// PrivKey is the Ed25519 key for signing checkpoints.
	PrivKey ed25519.PrivateKey
	// EscrowPublicKey is the encoded recipient key. An empty string disables sidecars.
	EscrowPublicKey string
	// DropSink receives notifications when captures are dropped.
	DropSink DropSink
	// MetricsSink receives broader capture observability events for soak
	// dashboards. Optional; nil disables these counters.
	MetricsSink MetricsSink
	// QueueSize is the bounded channel capacity. Zero uses a default of 4096.
	QueueSize int
	// BuildVersion is the pipelock version string baked into every summary.
	BuildVersion string
	// BuildSHA is the git commit SHA baked into every summary.
	BuildSHA string
}

// defaultQueueSize is used when WriterConfig.QueueSize is zero or negative.
const defaultQueueSize = 4096

// Writer implements CaptureObserver by buffering capture entries in a bounded
// async queue and persisting them via per-session recorder instances.
type Writer struct {
	baseCfg      recorder.Config
	redactFn     recorder.RedactFunc
	privKey      ed25519.PrivateKey
	escrowPub    *escrow.PublicKey
	writeSidecar func(path string, data []byte, mode os.FileMode) error
	// sidecarFailures belongs to the worker goroutine.
	sidecarFailures int
	dropSink        DropSink
	metricsSink     MetricsSink
	recorders       map[string]*recorder.Recorder
	payloadSeq      map[string]uint64
	metaRec         *recorder.Recorder
	ch              chan captureEntry
	buildVersion    string
	buildSHA        string
	dropped         atomic.Int64
	closed          atomic.Bool
	closeOnce       sync.Once
	done            chan struct{}
}

// captureEntry is the internal message passed through the async channel from
// observer methods to the worker goroutine.
type captureEntry struct {
	entry        recorder.Entry
	summary      CaptureSummary
	scannerInput string
	wirePayload  string
	actionClass  string
}

// NewWriter creates a Writer and starts its background worker goroutine.
// The meta recorder is created immediately for drop sentinel entries.
func NewWriter(cfg WriterConfig) (*Writer, error) {
	queueSize := cfg.QueueSize
	if queueSize <= 0 {
		queueSize = defaultQueueSize
	}

	escrowPub, err := escrow.ParsePublicKey(cfg.EscrowPublicKey)
	if err != nil {
		return nil, fmt.Errorf("invalid capture escrow public key: %w", err)
	}

	// Create the meta recorder for drop sentinels. It lives in a
	// "capture-meta" subdirectory under the base evidence dir.
	metaCfg := cfg.RecorderConfig
	metaCfg.Dir = filepath.Join(cfg.RecorderConfig.Dir, metaSessionID)

	metaRec, err := recorder.New(metaCfg, cfg.RedactFn, cfg.PrivKey)
	if err != nil {
		return nil, fmt.Errorf("creating capture-meta recorder: %w", err)
	}

	w := &Writer{
		baseCfg:      cfg.RecorderConfig,
		redactFn:     cfg.RedactFn,
		privKey:      cfg.PrivKey,
		escrowPub:    escrowPub,
		writeSidecar: writeNewSidecar,
		dropSink:     cfg.DropSink,
		metricsSink:  cfg.MetricsSink,
		recorders:    make(map[string]*recorder.Recorder),
		payloadSeq:   make(map[string]uint64),
		metaRec:      metaRec,
		ch:           make(chan captureEntry, queueSize),
		buildVersion: cfg.BuildVersion,
		buildSHA:     cfg.BuildSHA,
		done:         make(chan struct{}),
	}

	go w.worker()

	return w, nil
}

// sanitizeSessionID validates that a session ID is safe to use as a directory
// name. It rejects empty strings, path separators, and traversal sequences.
func sanitizeSessionID(id string) (string, error) {
	if id == "" {
		return "", fmt.Errorf("empty session ID")
	}
	if strings.ContainsAny(id, "/\\") || strings.Contains(id, "..") {
		return "", fmt.Errorf("invalid session ID %q: contains path separator or traversal", id)
	}
	if !utf8.ValidString(id) {
		return "", fmt.Errorf("invalid session ID %q: not valid UTF-8", id)
	}
	// Use filepath.Base as defense in depth.
	return filepath.Base(id), nil
}

// getRecorder returns the recorder for a session, creating one if needed.
// Called only from the worker goroutine (no mutex needed).
func (w *Writer) getRecorder(sessionID string) (*recorder.Recorder, error) {
	if rec, ok := w.recorders[sessionID]; ok {
		return rec, nil
	}

	safe, err := sanitizeSessionID(sessionID)
	if err != nil {
		return nil, fmt.Errorf("session ID sanitization: %w", err)
	}

	cfg := w.baseCfg
	cfg.Dir = filepath.Join(w.baseCfg.Dir, safe)

	rec, err := recorder.New(cfg, w.redactFn, w.privKey)
	if err != nil {
		return nil, fmt.Errorf("creating session recorder %q: %w", safe, err)
	}

	w.recorders[sessionID] = rec
	return rec, nil
}

// writePayloadSidecar encrypts scannerInput to a sidecar file and returns
// the filename. seq is the per-session sidecar ordinal, not recorder seq.
// Returns ("", nil) if no escrow key is configured or payload is empty.
func (w *Writer) writePayloadSidecar(sessionDir, sessionID string, seq uint64, payload string) (string, error) {
	if w.escrowPub == nil || payload == "" {
		return "", nil
	}

	filename := fmt.Sprintf("%06d.payload.enc", seq)
	if w.escrowPub.IsHybrid() {
		// A writer restart may reuse the ordinal. Hybrid sidecars need a
		// unique reference across writers for the record binding.
		var token [16]byte
		rand.Read(token[:])
		filename = fmt.Sprintf("%06d-%x.payload.enc", seq, token)
	}
	path := filepath.Join(filepath.Clean(sessionDir), filename)

	binding := escrow.Binding{Kind: escrow.CapturePayload, Session: sessionID, Ref: filename}
	encrypted, err := w.escrowPub.Seal(binding, []byte(payload))
	if err != nil {
		return "", fmt.Errorf("encrypt payload: %w", err)
	}

	write := os.WriteFile
	if w.escrowPub.IsHybrid() {
		write = w.writeSidecar
	}
	if err := write(path, encrypted, 0o600); err != nil {
		return "", fmt.Errorf("write payload sidecar: %w", err)
	}

	return filename, nil
}

// writeNewSidecar creates a file that must not exist and removes that same file
// if the write fails. It needs no hard links, so it works on network and FUSE
// mounts. Open and remove both use the cleaned path: a directory symlink before
// ".." makes the path as spelled a different file, and removing that spelling
// would delete the wrong one and leave the partial sidecar behind.
func writeNewSidecar(path string, data []byte, mode os.FileMode) error {
	clean := filepath.Clean(path)
	file, err := os.OpenFile(clean, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err = errors.Join(err, file.Close()); err != nil {
		return errors.Join(err, os.Remove(clean))
	}
	return nil
}

// reportSidecarFailure logs the first lost payload and every 100th after it.
// The summary is still recorded, so nothing else tells the operator.
func (w *Writer) reportSidecarFailure(err error) {
	w.sidecarFailures++
	if w.sidecarFailures%dropSentinelInterval == 1 {
		slog.Error("captured payload wasn't saved; only its summary was recorded", "failures", w.sidecarFailures, "error", err)
	}
}

// worker reads entries from the channel and persists them. It runs in a
// dedicated goroutine and is the only code that touches recorders or
// payloadSeq maps (no concurrent access).
func (w *Writer) worker() {
	defer close(w.done)

	for ce := range w.ch {
		rec, err := w.getRecorder(ce.entry.SessionID)
		if err != nil {
			w.recordDrop()
			continue
		}

		// Write payload sidecar if escrow is configured. Prefer scannerInput
		// (exact scanner input for deterministic replay). Fall back to
		// wirePayload (raw content before transformation) when scannerInput
		// is empty - ObserveResponseVerdict stores raw response bytes only
		// in wirePayload.
		sidecarPayload := ce.scannerInput
		if sidecarPayload == "" {
			sidecarPayload = ce.wirePayload
		}

		sessionDir := filepath.Join(w.baseCfg.Dir, ce.entry.SessionID)
		payloadSeq := w.payloadSeq[ce.entry.SessionID]
		w.payloadSeq[ce.entry.SessionID] = payloadSeq + 1

		payloadRef, sidecarErr := w.writePayloadSidecar(sessionDir, ce.entry.SessionID, payloadSeq, sidecarPayload)
		if sidecarErr != nil {
			// Sidecar failed -- keep the summary with PayloadComplete: false.
			w.reportSidecarFailure(sidecarErr)
			ce.summary.PayloadComplete = false
			ce.summary.PayloadRef = ""
		} else if payloadRef != "" {
			ce.summary.PayloadRef = payloadRef
			ce.summary.PayloadComplete = true
			ce.summary.PayloadBytes = len(sidecarPayload)
			h := sha256.Sum256([]byte(sidecarPayload))
			ce.summary.PayloadSHA256 = "sha256:" + hex.EncodeToString(h[:])
		}

		ce.entry.Detail = ce.summary
		if err := rec.Record(ce.entry); err != nil {
			w.recordDrop()
			continue
		}
		if w.metricsSink != nil {
			if ce.summary.SessionIDOriginal != "" {
				w.metricsSink.RecordCaptureSessionIDSanitized(
					captureSessionIDSanitizationReason(ce.summary.SessionIDOriginal))
			}
			w.metricsSink.RecordLearnCaptureRecord()
			w.recordLearnObservationMetrics(ce.summary.ActionClass)
			if reason, ok := actionClassSanitizationReason(ce.actionClass); ok {
				w.metricsSink.RecordCaptureActionClassSanitized(reason)
			}
		}
	}

	// Flush any remaining drop sentinel on close.
	if d := w.dropped.Load(); d > 0 && d%dropSentinelInterval != 0 {
		w.writeDropSentinel(d)
	}
}

// send performs a non-blocking send to the channel. If the writer has been
// closed or the channel is full, the entry is dropped and recorded.
func (w *Writer) send(ce captureEntry) {
	if w.closed.Load() {
		w.recordDrop()
		return
	}
	select {
	case w.ch <- ce:
	default:
		w.recordDrop()
	}
}

// recordDrop increments the atomic drop counter, notifies the DropSink, and
// periodically writes a sentinel entry to the meta recorder. A sentinel is
// emitted on the first drop and every dropSentinelInterval drops thereafter.
func (w *Writer) recordDrop() {
	n := w.dropped.Add(1)
	if w.dropSink != nil {
		w.dropSink.RecordCaptureDrop()
	}
	if w.metricsSink != nil {
		w.metricsSink.RecordLearnCaptureDrop()
	}
	if n == 1 || n%dropSentinelInterval == 0 {
		w.writeDropSentinel(n)
	}
}

func captureSessionIDSanitizationReason(original string) string {
	switch {
	case original == "":
		return "unknown"
	case len(original) > MaxSessionKeyLen:
		return "overlength"
	case strings.ContainsAny(original, `/\`) || strings.Contains(original, ".."):
		return "unsafe_path"
	default:
		return "unknown"
	}
}

// writeDropSentinel writes a capture_drop entry to the meta recorder.
func (w *Writer) writeDropSentinel(count int64) {
	_ = w.metaRec.Record(recorder.Entry{
		SessionID: metaSessionID,
		Type:      EntryTypeCaptureDrop,
		EventKind: EntryTypeCaptureDrop,
		Summary:   DropSummaryCaptureOverflow,
		Detail: CaptureDropDetail{
			Count:  int(count),
			Reason: dropReason,
		},
	})
}

// captureEventKind returns the event_kind string to stamp on a capture
// recorder.Entry. Event kind identifies the scanned surface; action_class in
// CaptureSummary carries the learn-and-lock action taxonomy.
func captureEventKind(surface string) string {
	return surface
}

// buildSummary constructs a CaptureSummary, truncating scanner and wire
// payload samples to maxScannerSample bytes. actionClass carries the
// canonical learn-and-lock action verb when the call site classified inline.
// Empty or non-canonical values are omitted from the wire so compile review can
// count missing classifications honestly instead of inventing a default.
func (w *Writer) buildSummary(
	surface, subsurface, configHash, agent, profile string,
	actionClass string,
	sessionIDOriginal string,
	scannerInput string,
	payloadComplete bool,
	transformKind, wirePayload string,
	batchIndex *int,
	req CaptureRequest,
	rawFindings, effectiveFindings []Finding,
	effectiveAction, outcome, skipReason string,
) CaptureSummary {
	// Default effectiveAction to "allow" when empty so shadow replay can
	// compute a non-empty original_verdict. Capture call sites that leave
	// EffectiveAction empty for clean traffic should be migrated to set
	// config.ActionAllow explicitly; this defensive default keeps the
	// shadow pipeline functional in the meantime.
	if effectiveAction == "" {
		effectiveAction = ActionAllow
	}
	s := CaptureSummary{
		CaptureSchemaVersion: CaptureSchemaV1,
		Surface:              surface,
		Subsurface:           subsurface,
		BatchIndex:           batchIndex,
		ConfigHash:           configHash,
		BuildVersion:         w.buildVersion,
		BuildSHA:             w.buildSHA,
		Agent:                agent,
		Profile:              profile,
		ActionClass:          summaryActionClass(actionClass),
		SessionIDOriginal:    sessionIDOriginal,
		PayloadComplete:      payloadComplete,
		TransformKind:        transformKind,
		Request:              req,
		RawFindings:          rawFindings,
		EffectiveFindings:    effectiveFindings,
		EffectiveAction:      effectiveAction,
		Outcome:              outcome,
		SkipReason:           skipReason,
	}

	if scannerInput != "" {
		s.ScannerBytes = len(scannerInput)
		if len(scannerInput) > maxScannerSample {
			s.ScannerSample = scannerInput[:maxScannerSample]
		} else {
			s.ScannerSample = scannerInput
		}
	}

	if wirePayload != "" && wirePayload != scannerInput {
		s.WirePayloadBytes = len(wirePayload)
		if len(wirePayload) > maxScannerSample {
			s.WirePayloadSample = wirePayload[:maxScannerSample]
		} else {
			s.WirePayloadSample = wirePayload
		}
	}

	// When redaction is configured, strip sensitive inline content from the
	// summary. Metadata (sizes, hashes, surface, action) is preserved; exact
	// content reaches only the encrypted payload sidecars.
	if w.redactFn != nil {
		s.ScannerSample = redactedPlaceholder
		s.WirePayloadSample = redactedPlaceholder
		s.Request.Headers = nil
		if s.Request.BodySample != "" {
			s.Request.BodySample = redactedPlaceholder
		}
		if s.Request.ToolArgsJSON != "" {
			s.Request.ToolArgsJSON = redactedPlaceholder
		}
		for i := range s.RawFindings {
			s.RawFindings[i].MatchText = ""
		}
		for i := range s.EffectiveFindings {
			s.EffectiveFindings[i].MatchText = ""
		}
	}

	return s
}

func summaryActionClass(actionClass string) string {
	actionClass = strings.ToLower(strings.TrimSpace(actionClass))
	if receipt.ValidActionType(receipt.ActionType(actionClass)) {
		return actionClass
	}
	return ""
}

func metricActionClass(actionClass string) string {
	actionClass = summaryActionClass(actionClass)
	if actionClass == "" {
		return string(receipt.ActionUnclassified)
	}
	return actionClass
}

func actionClassSanitizationReason(actionClass string) (string, bool) {
	trimmed := strings.TrimSpace(actionClass)
	normalized := strings.ToLower(trimmed)
	if trimmed == "" {
		return actionClassSanitizedMissing, true
	}
	if !receipt.ValidActionType(receipt.ActionType(normalized)) {
		return actionClassSanitizedNonCanonical, true
	}
	if normalized != actionClass {
		return actionClassSanitizedNormalized, true
	}
	return "", false
}

func (w *Writer) recordLearnObservationMetrics(actionClass string) {
	actionClass = metricActionClass(actionClass)
	w.metricsSink.RecordLearnObservationEvent(actionClass)
}

// normalizeEffectiveAction returns ActionAllow when the input is empty,
// matching the writer's defensive default. Observe* call sites use this
// before constructing recorder.Entry.Summary so the Summary tail and the
// CaptureSummary.EffectiveAction field always agree on the same value.
func normalizeEffectiveAction(s string) string {
	if s == "" {
		return ActionAllow
	}
	return s
}

// ObserveURLVerdict implements CaptureObserver for URL pipeline verdicts.
func (w *Writer) ObserveURLVerdict(_ context.Context, rec *URLVerdictRecord) {
	// URL verdicts have no separate scanner input; the URL is the input.
	scannerInput := rec.Request.URL
	w.send(captureEntry{
		entry: recorder.Entry{
			SessionID: rec.SessionID,
			TraceID:   rec.RequestID,
			Type:      EntryTypeCapture,
			EventKind: captureEventKind(SurfaceURL),
			Transport: rec.Transport,
			Summary:   rec.Subsurface + ":" + normalizeEffectiveAction(rec.EffectiveAction),
		},
		summary: w.buildSummary(
			SurfaceURL, rec.Subsurface, rec.ConfigHash, rec.Agent, rec.Profile,
			rec.ActionClass,
			rec.SessionIDOriginal,
			scannerInput, true, TransformRaw, "", nil,
			rec.Request, rec.RawFindings, rec.EffectiveFindings,
			normalizeEffectiveAction(rec.EffectiveAction), rec.Outcome, rec.SkipReason,
		),
		scannerInput: scannerInput,
		actionClass:  rec.ActionClass,
	})
}

// ObserveResponseVerdict implements CaptureObserver for response injection verdicts.
func (w *Writer) ObserveResponseVerdict(_ context.Context, rec *ResponseVerdictRecord) {
	wire := string(rec.WirePayload)
	w.send(captureEntry{
		entry: recorder.Entry{
			SessionID: rec.SessionID,
			TraceID:   rec.RequestID,
			Type:      EntryTypeCapture,
			EventKind: captureEventKind(SurfaceResponse),
			Transport: rec.Transport,
			Summary:   rec.Subsurface + ":" + normalizeEffectiveAction(rec.EffectiveAction),
		},
		summary: w.buildSummary(
			SurfaceResponse, rec.Subsurface, rec.ConfigHash, rec.Agent, rec.Profile,
			rec.ActionClass,
			rec.SessionIDOriginal,
			"", false, rec.TransformKind, wire, nil,
			rec.Request, rec.RawFindings, rec.EffectiveFindings,
			normalizeEffectiveAction(rec.EffectiveAction), rec.Outcome, rec.SkipReason,
		),
		wirePayload: wire,
		actionClass: rec.ActionClass,
	})
}

// ObserveDLPVerdict implements CaptureObserver for DLP body-scan verdicts.
func (w *Writer) ObserveDLPVerdict(_ context.Context, rec *DLPVerdictRecord) {
	summary := w.buildSummary(
		SurfaceDLP, rec.Subsurface, rec.ConfigHash, rec.Agent, rec.Profile,
		rec.ActionClass,
		rec.SessionIDOriginal,
		rec.ScannerInput, false, rec.TransformKind, "", nil,
		rec.Request, rec.RawFindings, rec.EffectiveFindings,
		normalizeEffectiveAction(rec.EffectiveAction), rec.Outcome, rec.SkipReason,
	)
	// Propagate the pre-DLP redaction rewrite count separately so the audit
	// summary tells operators when bytes were modified on the wire. Set
	// outside buildSummary because that function's signature is already
	// long (per CLAUDE.md "do not add parameters to existing long-signature
	// functions"; a follow-up should migrate buildSummary to an options
	// struct).
	summary.RedactionRewritesApplied = rec.RedactionRewritesApplied
	w.send(captureEntry{
		entry: recorder.Entry{
			SessionID: rec.SessionID,
			TraceID:   rec.RequestID,
			Type:      EntryTypeCapture,
			EventKind: captureEventKind(SurfaceDLP),
			Transport: rec.Transport,
			Summary:   rec.Subsurface + ":" + normalizeEffectiveAction(rec.EffectiveAction),
		},
		summary:      summary,
		scannerInput: rec.ScannerInput,
		actionClass:  rec.ActionClass,
	})
}

// ObserveCEEVerdict implements CaptureObserver for cross-entry entropy verdicts.
func (w *Writer) ObserveCEEVerdict(_ context.Context, rec *CEERecord) {
	summary := w.buildSummary(
		SurfaceCEE, rec.Subsurface, rec.ConfigHash, rec.Agent, rec.Profile,
		rec.ActionClass,
		rec.SessionIDOriginal,
		rec.ScannerInput, false, rec.TransformKind, "", nil,
		rec.Request, rec.RawFindings, rec.EffectiveFindings,
		normalizeEffectiveAction(rec.EffectiveAction), rec.Outcome, rec.SkipReason,
	)
	// CEE inspection evidence is intentionally assigned outside buildSummary:
	// the summary constructor already has a long positional signature, and these
	// fields only apply to the CEE surface.
	summary.InspectionMode = rec.InspectionMode
	summary.FallbackReason = rec.FallbackReason
	w.send(captureEntry{
		entry: recorder.Entry{
			SessionID: rec.SessionID,
			TraceID:   rec.RequestID,
			Type:      EntryTypeCapture,
			EventKind: captureEventKind(SurfaceCEE),
			Transport: rec.Transport,
			Summary:   rec.Subsurface + ":" + normalizeEffectiveAction(rec.EffectiveAction),
		},
		summary:      summary,
		scannerInput: rec.ScannerInput,
		actionClass:  rec.ActionClass,
	})
}

// ObserveToolPolicyVerdict implements CaptureObserver for tool policy verdicts.
func (w *Writer) ObserveToolPolicyVerdict(_ context.Context, rec *ToolPolicyRecord) {
	w.send(captureEntry{
		entry: recorder.Entry{
			SessionID: rec.SessionID,
			TraceID:   rec.RequestID,
			Type:      EntryTypeCapture,
			EventKind: captureEventKind(SurfaceToolPolicy),
			Transport: rec.Transport,
			Summary:   rec.Subsurface + ":" + normalizeEffectiveAction(rec.EffectiveAction),
		},
		summary: w.buildSummary(
			SurfaceToolPolicy, rec.Subsurface, rec.ConfigHash, rec.Agent, rec.Profile,
			rec.ActionClass,
			rec.SessionIDOriginal,
			"", rec.Request.ToolArgsJSON != "", TransformRaw, "", rec.BatchIndex,
			rec.Request, rec.RawFindings, rec.EffectiveFindings,
			normalizeEffectiveAction(rec.EffectiveAction), rec.Outcome, rec.SkipReason,
		),
		actionClass: rec.ActionClass,
	})
}

// ObserveToolScanVerdict implements CaptureObserver for tool scan verdicts.
func (w *Writer) ObserveToolScanVerdict(_ context.Context, rec *ToolScanRecord) {
	w.send(captureEntry{
		entry: recorder.Entry{
			SessionID: rec.SessionID,
			TraceID:   rec.RequestID,
			Type:      EntryTypeCapture,
			EventKind: captureEventKind(SurfaceToolScan),
			Transport: rec.Transport,
			Summary:   rec.Subsurface + ":" + normalizeEffectiveAction(rec.EffectiveAction),
		},
		summary: w.buildSummary(
			SurfaceToolScan, rec.Subsurface, rec.ConfigHash, rec.Agent, rec.Profile,
			rec.ActionClass,
			rec.SessionIDOriginal,
			rec.ScannerInput, false, rec.TransformKind, "", rec.BatchIndex,
			rec.Request, rec.RawFindings, rec.EffectiveFindings,
			normalizeEffectiveAction(rec.EffectiveAction), rec.Outcome, rec.SkipReason,
		),
		scannerInput: rec.ScannerInput,
		actionClass:  rec.ActionClass,
	})
}

// Close drains the queue and closes all per-session recorders plus the meta
// recorder. Safe to call multiple times.
func (w *Writer) Close() error {
	var firstErr error
	w.closeOnce.Do(func() {
		w.closed.Store(true)
		close(w.ch)
		<-w.done

		for _, rec := range w.recorders {
			if err := rec.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}

		if err := w.metaRec.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	})

	return firstErr
}
