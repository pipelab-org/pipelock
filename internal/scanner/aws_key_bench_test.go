// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"fmt"
	"strings"
	"testing"
)

// Distinct candidates embedded in one run must not each search the entire
// rebuilt source before their missing edges reject them.
func BenchmarkAWSKeyRebuiltEmbeddedCandidates(b *testing.B) {
	for _, count := range []int{1000, 4000, 16000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			var text strings.Builder
			text.WriteByte('X')
			for i := range count {
				fmt.Fprintf(&text, "AKIA%016XZ", i)
			}
			view := text.String()
			b.SetBytes(int64(len(view)))
			for b.Loop() {
				c := awsKeyContext{source: view + ".", view: awsKeyRebuilt}
				if c.acceptsAWSKey(view, 0, len(view)) {
					b.Fatal("embedded candidate accepted")
				}
			}
		})
	}
}

// Malformed-escape views also check whether each candidate exists in the source.
func BenchmarkAWSKeyMalformedEmbeddedCandidates(b *testing.B) {
	for _, count := range []int{1000, 4000, 16000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			var text strings.Builder
			text.WriteByte('X')
			for i := range count {
				fmt.Fprintf(&text, "AKIA%016XZ", i)
			}
			view := text.String()
			b.SetBytes(int64(len(view)))
			for b.Loop() {
				c := awsKeyContext{source: view + "%zz", view: awsKeyRebuilt, junk: true}
				if c.acceptsAWSKey(view, 0, len(view)) {
					b.Fatal("unchanged embedded candidate accepted")
				}
			}
		})
	}
}

// awsKeyDottedCandidates returns a view of count different candidates in
// scrambled case that each stand alone, and a source that has a dot inside
// each one. None is a key: scrambled case counts only unbroken.
func awsKeyDottedCandidates(count int) (view, source string) {
	var v, s strings.Builder
	for i := range count {
		id := fmt.Sprintf("AkIa%016x", i)
		v.WriteString(id + " ")
		s.WriteString(id[:17] + "." + id[17:] + " ")
	}
	return v.String(), s.String()
}

// Candidates that stand alone in a rebuilt view must not each search the
// letters and digits of the whole source either.
func BenchmarkAWSKeyRebuiltStandaloneCandidates(b *testing.B) {
	for _, count := range []int{1000, 4000, 16000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			view, source := awsKeyDottedCandidates(count)
			b.SetBytes(int64(len(view)))
			for b.Loop() {
				c := awsKeyContext{source: source, view: awsKeyRebuilt}
				if c.acceptsAWSKey(view, 0, len(view)) {
					b.Fatal("scrambled split candidate accepted")
				}
			}
		})
	}
}
