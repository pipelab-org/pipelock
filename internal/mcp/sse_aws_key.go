// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// sseAWSKeys finds AWS access key IDs split over the values of a stream's event,
// retry and data fields. The joined text of an event has no mark where one value
// ends, so a value before a split key would hide where the key starts.
type sseAWSKeys struct {
	all  sseValues // of every field
	data sseValues // of the data fields, which an event name would stand between
}

// sseValues is the last values of a stream, with a line break between them.
type sseValues string

// split returns the key IDs that values complete, and keeps values for the next
// event. joinedTail is the text the stream keeps of earlier events for its joined
// scans, and the values here reach back exactly as far.
func (v *sseValues) split(values []string, joinedTail string) []string {
	tail := lastValues(string(*v), len(joinedTail))
	*v = sseValues(tail)
	if len(values) == 0 {
		return nil // no break either, or a stream of empty events would grow this
	}
	*v = sseValues(strings.Clone(lastValues(tail+"\n"+strings.Join(values, "\n"), normalize.StreamTailMaxBytes)))
	// The tail counts as one value, so a key it already completed is not
	// reported again.
	return scanner.SplitAWSAccessKeyIDs(append([]string{tail}, values...))
}

// lastValues returns the end of text that holds size bytes of values, without
// counting the breaks between them, and the byte before it. That byte tells the
// matcher whether a key at the cut stands alone.
func lastValues(text string, size int) string {
	if size == 0 {
		return ""
	}
	cut := len(text)
	for kept := 0; cut > 0 && kept < size; cut-- {
		if text[cut-1] != '\n' {
			kept++
		}
	}
	return text[max(0, cut-1):]
}

// next returns the key IDs that one more event completes. text is the event with
// its field labels. joinedTail and dataTail are what the stream keeps of earlier
// events, all of it and only the data. Every event gets the full look, because an
// escape, a space or an unusual character can hide the prefix of a key from a
// quick one.
func (k *sseAWSKeys) next(text, joinedTail, dataTail string) []string {
	var event, id, retry string
	for line := range strings.SplitSeq(text, "\n") {
		name, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch {
		case name == "event":
			event = value
		case name == "id":
			id = value
		case name == "retry" && !isSSERetryDelay(line):
			retry = value
		}
	}
	var values []string
	if joined := sseRollingEventText(text, "\n"); joined != "" {
		values = strings.Split(joined, "\n")
	}
	data := sseDataValues(text)
	same := k.all == k.data && joinedTail == dataTail && slices.Equal(values, data)
	ids := k.all.split(values, joinedTail)
	if same {
		k.data = k.all
	} else {
		ids = append(ids, k.data.split(data, dataTail)...)
	}
	// A reader takes the event name, the id and the data apart, so the other
	// fields don't stand between one of them and the data.
	for _, field := range []string{event, id, retry} {
		if field != "" {
			ids = append(ids, scanner.SplitAWSAccessKeyIDs(append([]string{field}, data...))...)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// sseDataValues returns the data values of an event that hold any text.
func sseDataValues(text string) []string {
	var values []string
	for line := range strings.SplitSeq(text, "\n") {
		if value, ok := strings.CutPrefix(line, "data:"); ok && strings.TrimSpace(value) != "" {
			values = append(values, strings.TrimPrefix(value, " "))
		}
	}
	return values
}
