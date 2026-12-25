// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// TestFragmentHistoryFindings sends requests of ordinary text with values split
// between them. The scan that recalls what it read before must report what a scan
// of every byte does.
func TestFragmentHistoryFindings(t *testing.T) {
	s := inertTestScanner(t, false, segmentTestRule{name: "record label", regex: `(?i)\b(zqr|record no)[\s:#=]{1,4}\d{9}\b`})
	full := inertTestScanner(t, false, segmentTestRule{name: "record label", regex: `(?i)\b(zqr|record no)[\s:#=]{1,4}\d{9}\b`})
	full.textProofsOff = true
	key := "AKIA" + "QZ7RNP4XWM2KTJ8L"
	label := "zqr: 123456789"
	split := map[int]string{ // the request a value starts in
		6:  key,
		9:  label,
		12: base64.StdEncoding.EncodeToString([]byte("x " + key + " y")),
		15: hex.EncodeToString([]byte(" " + label + " ")),
	}
	fb := NewFragmentBuffer(24000, 10, 300)
	owner := testCEEIdentity("history")
	stream := owner.Stream("arguments")
	rng := testrand.New(5, 11)
	shapes := []string{"json", "code", "log", "prose"}
	head, found, clean, recalled := "", 0, 0, 0
	for i := range 20 {
		text := head + ordinaryText(rng, shapes[i%len(shapes)], 2200)
		head = ""
		if value := split[i]; value != "" {
			cut := len(value) / 2
			text, head = text+" "+value[:cut], value[cut:]+" "
		}
		item := FragmentAppend{Group: stream, Stream: stream, Payload: []byte(text), SourceRequestID: []byte(fmt.Sprint(i))}
		fb.mu.Lock()
		var history []fragment
		result := fb.appendSnapshotLocked(owner.Key(), stream.Key(), stream.Key(), FragmentPiece{Data: item.Payload}, item.SourceRequestID, &history)
		fb.retainStreamLocked(owner.Key(), stream.Key())
		fb.mu.Unlock()
		if result.Refused() {
			t.Fatal(result)
		}
		before := s.historyStretches.size()
		got := fb.scanBatchObserved(t.Context(), s, history, owner.Key(), stream.Key(), nil)
		if want := scanFragmentsForSecrets(t.Context(), full, history); !reflect.DeepEqual(want, got) {
			t.Fatalf("request %d: %v, want %v", i, got, want)
		}
		if split[i-1] != "" && len(got) == 0 {
			t.Errorf("request %d completes a value that nobody reports", i)
		}
		if len(got) > 0 {
			found++
			continue
		}
		if clean++; before > 0 && s.historyStretches.size() < before+before/2 {
			recalled++
		}
	}
	if found < len(split) || clean == 0 || recalled == 0 {
		t.Fatalf("%d requests with a finding, %d without, %d that recalled the ones before", found, clean, recalled)
	}
}

// TestFragmentHistoryBelongsToItsOwner reads one history for several owners. Each
// starts from nothing, and none takes a place among the requesters of bodies.
func TestFragmentHistoryBelongsToItsOwner(t *testing.T) {
	s := inertTestScanner(t, false)
	rng := testrand.New(5, 12)
	var history []fragment
	for range 9 {
		history = append(history, fragment{data: []byte(ordinaryText(rng, "code", 2500))})
	}
	read := func(ctx context.Context, owner, stream string, history []fragment) int {
		t.Helper()
		before := s.historyStretches.size()
		// Another buffer, so that no whole text is known.
		if got := NewFragmentBuffer(65536, 10, 300).scanBatchObserved(ctx, s, history, owner, stream, nil); len(got) != 0 {
			t.Fatal(got)
		}
		return s.historyStretches.size() - before
	}
	first := read(t.Context(), "one", "a", history[:8])
	if first < 20 {
		t.Fatalf("%d stretches kept", first)
	}
	if again := read(t.Context(), "one", "b", history); again == 0 || again > first/2 {
		t.Errorf("%d stretches were new after %d", again, first)
	}
	if other := read(t.Context(), "two", "a", history[:8]); other != first {
		t.Errorf("another owner kept %d stretches, not %d of its own", other, first)
	}
	// Streams without an owner do not know each other either.
	if a, b := read(t.Context(), "", "a", history[:8]), read(t.Context(), "", "b", history[:8]); a != first || b != first {
		t.Errorf("streams without an owner kept %d and %d stretches, not %d each", a, b, first)
	}
	for i := range 2 * cleanScanScopes {
		read(t.Context(), fmt.Sprint("owner ", i), "a", history[:8])
	}
	if n := s.historyStretches.size(); n > cleanScanScopes*2*historyStretchLimit {
		t.Errorf("%d stretches kept", n)
	}
	if s.cleanStretches.size() != 0 {
		t.Error("a history took a requester's place")
	}
	talk := ordinaryText(rng, "json", 30000)
	body := s.WithBodyFieldMemo(WithCleanScanScope(t.Context(), "agent"))
	if !s.cleanLargeField(body, talk, talk, cleanTextPolicy{}) || s.cleanStretches.size() == 0 {
		t.Error("a requester's body is no longer kept")
	}
	// An ended context neither learns nor recalls.
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	before := s.historyStretches.size()
	NewFragmentBuffer(65536, 10, 300).scanBatchObserved(ended, s, slices.Clone(history), "one", "c", &FragmentAppendResult{})
	if s.historyStretches.size() != before {
		t.Error("an ended scan left something behind")
	}
}
