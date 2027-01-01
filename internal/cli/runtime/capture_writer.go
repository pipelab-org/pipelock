// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"fmt"
	"os"

	"github.com/luckyPipewrench/pipelock/internal/capture"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/escrow"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

const (
	// captureMaxEntriesPerFile bounds evidence-*.jsonl files before rotation.
	captureMaxEntriesPerFile = 10000
	// captureQueueSize is the bounded async channel capacity for the capture
	// writer. Matches capture.defaultQueueSize; overflow drops + counts.
	captureQueueSize = 4096
)

func parseCaptureEscrowKey(value string) (*escrow.PublicKey, error) {
	key, err := escrow.ParsePublicKey(value)
	if err != nil {
		return nil, fmt.Errorf("invalid --capture-escrow-public-key: %w", err)
	}
	return key, nil
}

// buildCaptureWriter constructs a key-free evidence capture.Writer for the
// --capture-output flag. Shared by `pipelock run` and `pipelock mcp proxy` so
// both surfaces capture identically. redactFn is the DLP scrubber applied to
// captured payloads before they reach disk; callers gate it on
// flight_recorder.redact (default true). A nil metrics value disables the drop
// and capture-observability counters without tripping the typed-nil interface
// trap (the sinks stay nil interfaces, not interfaces wrapping a nil pointer).
func buildCaptureWriter(dir, escrowHex string, fileMode os.FileMode, redactFn recorder.RedactFunc, m *metrics.Metrics) (*capture.Writer, error) {
	if _, err := parseCaptureEscrowKey(escrowHex); err != nil {
		return nil, err
	}

	var dropSink capture.DropSink
	var metricsSink capture.MetricsSink
	if m != nil {
		dropSink = m
		metricsSink = m
	}

	return capture.NewWriter(capture.WriterConfig{
		RecorderConfig: recorder.Config{
			Enabled:           true,
			Dir:               dir,
			MaxEntriesPerFile: captureMaxEntriesPerFile,
			FileMode:          fileMode,
			// Redact gates the per-session recorder's DLP scrub. RedactFn
			// alone is inert without it (recorder applies redaction only when
			// cfg.Redact && redactFn != nil), so couple the two: callers that
			// pass a redactor get redaction, callers that pass nil do not.
			Redact: redactFn != nil,
		},
		RedactFn:        redactFn,
		EscrowPublicKey: escrowHex,
		DropSink:        dropSink,
		MetricsSink:     metricsSink,
		QueueSize:       captureQueueSize,
		BuildVersion:    cliutil.Version,
		BuildSHA:        cliutil.GitCommit,
	})
}
