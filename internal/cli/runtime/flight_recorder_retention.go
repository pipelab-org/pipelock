// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

const (
	defaultFlightRecorderRetentionInterval = 24 * time.Hour
	shutdownHistoricalExpiryTimeout        = 2 * time.Second
)

// expireFunc performs one expiry pass. It is a parameter rather than a
// package-level variable so tests substitute it per call: a mutable package
// seam is shared state, and these tests run in parallel.
type expireFunc func(*recorder.Recorder) (int, error)

func defaultStartupExpire(rec *recorder.Recorder) (int, error) {
	return rec.ExpireOldFiles()
}

func defaultShutdownHistoricalExpire(rec *recorder.Recorder) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownHistoricalExpiryTimeout)
	defer cancel()
	// Cancellation can be joined with earlier file errors. Report an
	// unfinished sweep so those failures remain visible to the operator.
	return rec.ExpireHistoricalEpochsIfDueContext(ctx, defaultFlightRecorderRetentionInterval)
}

func defaultExpire(rec *recorder.Recorder) (int, error) {
	activeRemoved, activeErr := rec.ExpireOldFiles()
	histRemoved, histErr := rec.ExpireHistoricalEpochsIfDue(defaultFlightRecorderRetentionInterval)
	return activeRemoved + histRemoved, errors.Join(activeErr, histErr)
}

func runFlightRecorderExpiryOnce(rec *recorder.Recorder, logW io.Writer, expire expireFunc) {
	if rec == nil {
		return
	}
	if expire == nil {
		expire = defaultExpire
	}
	removed, err := expire(rec)
	if err != nil {
		if logW != nil {
			_, _ = fmt.Fprintf(logW, "pipelock: recorder retention expiry failed: %v\n", err)
		}
		return
	}
	if removed > 0 && logW != nil {
		_, _ = fmt.Fprintf(logW, "pipelock: recorder retention expired %d old raw escrow sidecar(s)\n", removed)
	}
}

func startFlightRecorderRetention(
	ctx context.Context,
	wg *sync.WaitGroup,
	rec *recorder.Recorder,
	logW io.Writer,
	interval time.Duration,
	expire expireFunc,
) {
	if wg == nil || rec == nil {
		return
	}
	if interval <= 0 {
		interval = defaultFlightRecorderRetentionInterval
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				runFlightRecorderExpiryOnce(rec, logW, expire)
			case <-ctx.Done():
				if expire == nil {
					runFlightRecorderExpiryOnce(rec, logW, defaultShutdownHistoricalExpire)
				}
				return
			}
		}
	}()
}

func flightRecorderEvidenceWarning(dir string, retentionDays int) string {
	health, err := recorder.EvidenceDirectoryHealthForDir(dir, retentionDays)
	if err != nil {
		return fmt.Sprintf("evidence file-count health unavailable: %v", err)
	}
	if !health.NearSessionFileLimit {
		return ""
	}
	return health.FileCountVerdict()
}

// printFlightRecorderStatus reports where the enabled recorder writes. Callers
// derive recording from the live recorder or v3 receipt stream, not from the
// enabled setting: without a directory the recorder discards every entry, and
// calling that enabled would claim receipts that do not exist.
func printFlightRecorderStatus(logW io.Writer, recording bool, dir string) {
	if !recording {
		_, _ = fmt.Fprint(logW, "  Recorder: enabled but inert - no flight_recorder.dir configured; "+
			"no receipts will be written. Run 'pipelock init' and pass its config with --config, "+
			"or set flight_recorder.dir + signing_key_path.\n")
		return
	}
	_, _ = fmt.Fprintf(logW, "  Recorder: %s (flight recorder enabled)\n", dir)
}

func printFlightRecorderEvidenceWarning(logW io.Writer, dir string, retentionDays int) {
	if logW == nil || dir == "" {
		return
	}
	if warning := flightRecorderEvidenceWarning(dir, retentionDays); warning != "" {
		_, _ = fmt.Fprintf(logW, "  Recorder: WARNING - %s\n", warning)
	}
}
