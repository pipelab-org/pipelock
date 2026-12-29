// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// sseAWSKeys finds AWS access key IDs split over the values of a stream's event,
// retry and data fields. The joined text of an event has no mark where one value
// ends, so a value before a split key would hide where the key starts.
type sseAWSKeys struct {
	values string // the last values, with a line break between them
}

// lastValues returns the end of text that holds size bytes of values, without
// the breaks between them. A run of letters and digits that the cut would start
// in the middle is left out.
func lastValues(text string, size int) string {
	cut := len(text)
	for kept := 0; cut > 0 && kept < size; cut-- {
		if text[cut-1] != '\n' {
			kept++
		}
	}
	if cut == 0 || !partOfWord(rune(text[cut-1])) {
		return text[cut:]
	}
	return strings.TrimLeftFunc(text[cut:], partOfWord)
}

func partOfWord(r rune) bool {
	return r < utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsDigit(r))
}

// next returns the key IDs that one more event completes. text is the event with
// its field labels. joinedTail is the text the stream keeps of earlier events for
// its joined scans, and the values here reach back exactly as far. Every event
// gets the full look, because an escape, a space or an unusual character can hide
// the prefix of a key from a quick one.
func (k *sseAWSKeys) next(text, joinedTail string) []string {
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
	tail := lastValues(k.values, len(joinedTail))
	values := sseRollingEventText(text, "\n")
	// One byte more than any tail tells whether the next cut is inside a word.
	k.values = strings.Clone(lastValues(tail+"\n"+values, normalize.StreamTailMaxBytes+1))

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
