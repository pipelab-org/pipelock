// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/evidencename"
)

func TestAggregateEvidenceOwnership(t *testing.T) {
	const target = "https://api.vendor.example/data"
	events := []Event{
		{Event: testDLPEvent, RequestID: "later", Time: time.Unix(2, 0)},
		{Event: testDLPEvent, RequestID: "earlier", Time: time.Unix(1, 0)},
		{
			Event: eventKillSwitchDeny, RequestID: "first", Time: time.Unix(3, 0),
			Target: target, Patterns: []string{"original"}, BundleRules: []BundleRuleHit{{RuleID: "original"}},
		},
		{Event: eventKillSwitchDeny, RequestID: "second", Time: time.Unix(3, 0)},
	}
	for _, tc := range []struct {
		limit int
		want  []string
	}{
		{1, []string{"first"}},
		{math.MaxInt, []string{"first", "second", "earlier", "later"}},
	} {
		t.Run(strconv.Itoa(tc.limit), func(t *testing.T) {
			r := Aggregate(events, Options{MaxEvidence: tc.limit, Redact: true})
			var ids []string
			for _, e := range r.Evidence {
				ids = append(ids, e.RequestID)
			}
			if !reflect.DeepEqual(ids, tc.want) || cap(r.Evidence) != len(ids) {
				t.Fatalf("evidence %v, capacity %d", ids, cap(r.Evidence))
			}
			if r.Evidence[0].Target != "https://api.vendor.example" || events[2].Target != target {
				t.Fatal("selected target must be redacted only in the report")
			}
			if events[0].RequestID != "later" {
				t.Fatal("input reordered")
			}
		})
	}
	r := Aggregate(events, Options{})
	events[2].Patterns[0] = "changed"
	events[2].BundleRules[0].RuleID = "changed"
	if r.Evidence[0].Patterns[0] != "original" || r.Evidence[0].BundleRules[0].RuleID != "original" {
		t.Fatal("evidence shares mutable input")
	}
}

func TestAggregateEvidenceTieAtLimit(t *testing.T) {
	const limit = 7
	// More denials tie for first place than fit in the appendix.
	events := make([]Event, 64)
	for i := range events {
		events[i] = Event{Time: time.Unix(1, 0), Event: testDLPEvent, RequestID: strconv.Itoa(i)}
		if i%3 == 0 {
			events[i].Event = eventKillSwitchDeny
		}
	}

	got := Aggregate(events, Options{MaxEvidence: limit}).Evidence
	if len(got) != limit {
		t.Fatalf("got %d evidence entries, want %d", len(got), limit)
	}
	for i, ev := range got {
		if want := strconv.Itoa(3 * i); ev.RequestID != want {
			t.Fatalf("evidence %d has request ID %q, want %q", i, ev.RequestID, want)
		}
	}
}

func TestGenerateOrdering(t *testing.T) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	var events []Event
	for i := range 40 {
		e := Event{
			Time: time.Unix(int64(i*7%5), 0).UTC(), Event: testDLPEvent, Scanner: testScanner,
			RequestID: strconv.Itoa(i), URL: "https://api.vendor.example/" + strconv.Itoa(i),
		}
		if i%6 == 0 {
			e.Event = "intercept_http"
		} else if i%7 == 0 {
			e.Event = testEvCfgReload
			e.ConfigHash = e.RequestID
		}
		if err := enc.Encode(e); err != nil {
			t.Fatal(err)
		}
		events = append(events, e)
	}
	// Match the original timestamp sort, including timing records during ties.
	sort.Slice(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })
	opts := Options{MaxEvidence: 7, Redact: true}
	want := Aggregate(events, opts)
	got, err := Generate(&buf, ParseOptions{}, opts)
	if err != nil {
		t.Fatal(err)
	}
	got.Generated = want.Generated
	if !reflect.DeepEqual(got, want) {
		t.Fatal("generated report differs from timestamp-sorted aggregation")
	}
}

func TestGenerateStreamBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, tail string
		want       error
	}{
		{"oversized", strings.Repeat("x", 1<<20), bufio.ErrTooLong},
		{"receipt", evidencename.ReceiptProfilePrefix, evidencename.ErrReceiptProfile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := fixtureJSONL + "malformed\n" + tc.tail
			got, err := Generate(strings.NewReader(input), ParseOptions{}, Options{})
			if got != nil || !errors.Is(err, tc.want) {
				t.Fatalf("partial report %t, error %v", got != nil, err)
			}
			parsed, err := ParseEvents(strings.NewReader(input), ParseOptions{})
			if parsed.Events != nil || parsed.SkippedLines != 0 || !errors.Is(err, tc.want) {
				t.Fatalf("partial parse or wrong error: %v", err)
			}
		})
	}
	start := time.Date(2026, 3, 5, 10, 0, 1, 0, time.UTC)
	for _, tc := range []struct {
		name        string
		duration    time.Duration
		nilEvidence bool
	}{
		{"empty", 0, false},
		{"allowed", time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := iotest.OneByteReader(strings.NewReader("malformed\n" + fixtureJSONL))
			r, err := Generate(reader, ParseOptions{Since: start, Until: start.Add(tc.duration)}, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if r.Summary.SkippedLines != 1 || r.Summary.TotalEvents != int(tc.duration/time.Second) || len(r.Evidence) != 0 || (r.Evidence == nil) != tc.nilEvidence {
				t.Fatalf("summary %+v, evidence %#v", r.Summary, r.Evidence)
			}
		})
	}
}

func BenchmarkGenerateAudit(b *testing.B) {
	const rows = 100000
	for _, every := range []int{100, 2} {
		b.Run(fmt.Sprintf("blocked_%dpct", 100/every), func(b *testing.B) {
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			for i := range rows {
				e := Event{
					Time:      time.UnixMilli(int64(i) * 100).UTC(),
					Component: "pipelock", Level: "info", Event: testEvAllowed, Method: "GET",
					URL:      fmt.Sprintf("https://svc%d.example/data/%d?page=1", i%17, i),
					ClientIP: "192.0.2.5", RequestID: "req-" + strconv.Itoa(i), Message: "request allowed",
				}
				if i%every == 0 {
					e.Level = "warn"
					e.Event = testDLPEvent
					e.Scanner = "blocklist"
					e.Reason = "domain blocked"
					e.Message = "request blocked"
				} else {
					e.StatusCode = 200
					e.SizeBytes = 1234
				}
				if err := enc.Encode(e); err != nil {
					b.Fatal(err)
				}
			}
			b.SetBytes(int64(buf.Len()))
			b.ReportAllocs()
			for b.Loop() {
				r, err := Generate(bytes.NewReader(buf.Bytes()), ParseOptions{}, Options{Redact: true})
				if err != nil {
					b.Fatal(err)
				}
				if r.Summary.TotalEvents != rows || r.Summary.Blocks != rows/every || len(r.Evidence) != defaultMaxEvidence {
					b.Fatal(r.Summary)
				}
			}
		})
	}
}
