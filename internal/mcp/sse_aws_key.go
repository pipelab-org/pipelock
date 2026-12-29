// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// sseAWSKeyTailBytes holds the values an unfinished key ID may be split over. It
// is as long as the tail of the joined text, because escapes make a key longer. The
// line breaks between the values come on top, as the joined text has none.
const sseAWSKeyTailBytes = rollingTailSize

// sseAWSKeys finds AWS access key IDs split over the values of a stream's event,
// retry and data fields. The joined text of an event has no mark where one value
// ends, so a value before a split key would hide where the key starts.
type sseAWSKeys struct {
	tail string // the last values, with a line break between them
}

// lastValues returns the end of text, without a run of letters and digits that
// the cut would start in the middle.
func lastValues(text string) string {
	if len(text) <= sseAWSKeyTailBytes {
		return text
	}
	cut := len(text)
	for kept := 0; cut > 0 && kept < sseAWSKeyTailBytes; cut-- {
		if text[cut-1] != '\n' {
			kept++
		}
	}
	if cut == 0 {
		return text
	}
	if text[cut-1] == '\n' {
		return text[cut:]
	}
	text = text[cut:]
	return strings.TrimLeftFunc(text, func(r rune) bool {
		return r == utf8.RuneError || r < utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsDigit(r))
	})
}

// next returns the key IDs that one more event completes. text is the event with
// its field labels. Every event gets the full look, because an escape, a space
// or an unusual character can hide the prefix of a key from a quick one.
func (k *sseAWSKeys) next(text string) []string {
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
	tail := k.tail
	values := sseRollingEventText(text, "\n")
	k.tail = lastValues(tail + "\n" + values)

	// The tail counts as one value, so a key it already completed is not
	// reported again.
	ids := scanner.SplitAWSAccessKeyIDs(append([]string{tail}, strings.Split(values, "\n")...))
	// A reader takes the event name, the id and the data apart, so the other
	// fields don't stand between one of them and the data.
	for _, field := range []string{event, id, retry} {
		if field != "" {
			ids = append(ids, scanner.SplitAWSAccessKeyIDs(append([]string{field}, sseDataValues(text)...))...)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func sseDataValues(text string) []string {
	var values []string
	for line := range strings.SplitSeq(text, "\n") {
		if value, ok := strings.CutPrefix(line, "data:"); ok {
			values = append(values, strings.TrimPrefix(value, " "))
		}
	}
	return values
}
