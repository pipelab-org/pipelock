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

// sseAWSKeyTailBytes holds the values an unfinished key ID may be split over.
const sseAWSKeyTailBytes = 128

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
	cut := len(text) - sseAWSKeyTailBytes
	if text[cut-1] == '\n' {
		return text[cut:]
	}
	text = text[cut:]
	return strings.TrimLeftFunc(text, func(r rune) bool {
		return r == utf8.RuneError || r < utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsDigit(r))
	})
}

// next returns the key IDs that one more event completes. text is the event with
// its field labels, and rolling is its joined text.
func (k *sseAWSKeys) next(text, rolling string) []string {
	var event, id, retry, firstData string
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
		case name == "data" && firstData == "":
			firstData = value
		}
	}
	tail := k.tail
	flat := strings.ReplaceAll(tail, "\n", "")
	values := sseRollingEventText(text, "\n")
	k.tail = lastValues(tail + "\n" + values)

	var ids []string
	if mayHoldAWSKey(rolling) || startsAWSKey(flat, rolling) {
		// The tail counts as one value, so a key it already completed is not
		// reported again.
		ids = scanner.SplitAWSAccessKeyIDs(append([]string{tail}, strings.Split(values, "\n")...))
	}
	// A reader takes the event name, the id and the data apart, so the other
	// fields don't stand between one of them and the data.
	for _, field := range []string{event, id, retry} {
		if field != "" && startsAWSKey(field, firstData) {
			ids = append(ids, scanner.SplitAWSAccessKeyIDs(append([]string{field}, sseDataValues(text)...))...)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// startsAWSKey reports whether a key ID may start in value and go on in next.
func startsAWSKey(value, next string) bool {
	const part = 3 // a prefix split after its first, second or third letter
	next = next[:min(len(next), part)]
	return mayHoldAWSKey(value) || mayHoldAWSKey(value[max(0, len(value)-part):]+next)
}

// mayHoldAWSKey is a cheap first look for the prefix of a key ID. An escape may
// stand for a letter of the prefix, so text with one always gets the full look.
func mayHoldAWSKey(text string) bool {
	return scanner.MayHoldAWSAccessKeyID(text) || strings.ContainsAny(text, `%&\`)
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
