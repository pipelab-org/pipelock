// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/evidencename"
)

// ParseOptions controls which events to include.
type ParseOptions struct {
	Since time.Time // include events at or after this time
	Until time.Time // include events before this time (zero = no limit)
}

// ParseResult contains parsed events and metadata about the parse.
type ParseResult struct {
	Events       []Event
	SkippedLines int // count of non-empty lines that failed JSON parsing
}

// ParseEvents reads newline-delimited JSON from r and returns parsed events
// sorted by timestamp. Malformed lines are counted (not silently dropped)
// so the report can surface data integrity issues.
func ParseEvents(r io.Reader, opts ParseOptions) (ParseResult, error) {
	events, skipped, err := parseEvents(r, opts)
	result := ParseResult{SkippedLines: skipped}
	if len(events) != 0 {
		result.Events = make([]Event, len(events))
		for i, ev := range events {
			result.Events[i] = *ev
		}
	}
	return result, err
}

// Keep decoded events in place while growing and sorting the log.
func parseEvents(r io.Reader, opts ParseOptions) ([]*Event, int, error) {
	var events []*Event
	var skipped int
	scanner := bufio.NewScanner(r)
	scanner.Split(evidencename.SplitLegacyJSONLines)

	// 1 MiB max line size to handle verbose audit entries safely.
	const maxLineSize = 1 << 20
	scanner.Buffer(make([]byte, 0, maxLineSize), maxLineSize)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			skipped++
			continue
		}

		// Apply time filters.
		if !opts.Since.IsZero() && ev.Time.Before(opts.Since) {
			continue
		}
		if !opts.Until.IsZero() && !ev.Time.Before(opts.Until) {
			continue
		}

		events = append(events, &ev)
	}

	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, 0, fmt.Errorf("audit report cannot inspect the rest of an oversized log; for receipt evidence use 'pipelock verify-receipt <path>': %w", err)
		}
		return nil, 0, err
	}

	// Audit times are whole seconds. Keep log order within a second: pairing an
	// airlock_deny with its companion row depends on it.
	sort.SliceStable(events, func(i, j int) bool {
		return events[i].Time.Before(events[j].Time)
	})

	return events, skipped, nil
}
