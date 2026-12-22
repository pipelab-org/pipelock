// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPlan(t *testing.T) {
	a := makePlan(5, 80, 70, "plain")
	if !reflect.DeepEqual(a, makePlan(5, 80, 70, "plain")) || reflect.DeepEqual(a, makePlan(6, 80, 70, "plain")) {
		t.Fatal("seed does not reproduce and distinguish plans")
	}
	for _, r := range makePlan(1, 20, 100, "plain") {
		if r.Host != "garden.example" {
			t.Fatal(r.Host)
		}
	}
}

func TestQuantiles(t *testing.T) {
	if got := quantiles([]float64{4, 3, 1, 2}); got != (distribution{2, 4, 4, 4}) {
		t.Fatal(got)
	}
}

func TestRatios(t *testing.T) {
	if got := ratios([]float64{.75, 1.25}); got != (ratio{1, .75, 1.25, "inconclusive"}) {
		t.Fatal(got)
	}
}

func TestEventOrder(t *testing.T) {
	want := frames(3, request{Body: "green beans"})
	for _, tc := range []struct {
		name  string
		wire  []string
		valid bool
	}{
		{"in order", want, true},
		{"reordered", []string{want[1], want[0], want[2], want[3]}, false},
		{"missing", want[:3], false},
		{"extra", append(slices.Clone(want), want[0]), false},
		{"changed payload", []string{want[0], want[1], want[2], "data: peas\n\n"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := strings.Join(tc.wire, "")
			b, s, err := readEvents(strings.NewReader(wire), time.Now(), want)
			if (err == nil) != tc.valid {
				t.Fatalf("readEvents error %v", err)
			}
			if tc.valid && (string(b) != wire || len(s.events) != 3) {
				t.Fatal("wrong bytes or event interval count")
			}
		})
	}
}

func TestTailWaitsForCompleteOutcome(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence-one.jsonl")
	f, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	observer := tailObserver{dir: dir, offsets: map[string]int64{}}
	for _, part := range []struct {
		data     string
		outcomes int
	}{
		{"{\"type\":\"action_receipt\",\"detail\":{\"action_record\":{\"decision_phase\":\"intent\"}}}\n", 0},
		{"{\"type\":\"action_receipt\",\"detail\":{\"action_record\":", 0},
		{"{\"decision_phase\":\"outcome\"}}}\n", 1},
		{"", 1},
	} {
		if _, err = f.WriteString(part.data); err != nil {
			t.Fatal(err)
		}
		if err = observer.advance(); err != nil || observer.outcomes != part.outcomes {
			t.Fatalf("advance = %d, %v", observer.outcomes, err)
		}
	}
}

func TestPlanIncludesWarmups(t *testing.T) {
	if got := planLength(32); got != 139 {
		t.Fatalf("planned %d requests, want 2 first requests, 41 warmups and 96 measurements", got)
	}
}

func TestChildEnvironmentPreservesRouting(t *testing.T) {
	routing := []string{"HTTPS_PROXY=http://proxy.example", "http_proxy=http://proxy.example", "NO_PROXY=localhost", "NODE_USE_ENV_PROXY=1", "GOPROXY=off"}
	input := append(slices.Clone(routing), "HOME=/previous", "OTHER=unrelated", "GOMAXPROCS=8")
	if got := childEnvironment(input); !slices.Equal(got, routing) {
		t.Fatalf("child environment = %v", got)
	}
}

func TestMixedTargetsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, row := range makePlan(3, 200, 70, "mixed") {
		if _, err := url.ParseRequestURI(row.Target); err != nil || seen[row.Target] {
			t.Fatalf("target %q repeated=%v error=%v", row.Target, seen[row.Target], err)
		}
		seen[row.Target] = true
	}
}
