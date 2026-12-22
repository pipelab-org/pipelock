// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

var warmConcurrency = [...]int{1, 8, 32}

func planLength(measured int) int {
	total := 2 // Cold and restart.
	for _, workers := range warmConcurrency {
		total += workers + measured
	}
	return total
}

type request struct{ Host, Target, Kind, Body, Post string }

func content(r *rand.Rand, n int, prefix, suffix string) string {
	places := [...]string{"north plot", "south field", "small greenhouse", "kitchen garden", "orchard", "terrace"}
	crops := [...]string{"green beans", "ripe tomatoes", "sweet peas", "new potatoes", "carrots", "yellow squash", "basil", "leeks"}
	notes := [...]string{" are ready for picking. ", " need water this week. ", " grew well in the rain. ", " are still flowering. "}
	var body strings.Builder
	body.Grow(n)
	body.WriteString(prefix)
	for body.Len() < n-len(suffix) {
		body.WriteString("In the ")
		body.WriteString(places[r.IntN(len(places))])
		body.WriteString(" the ")
		body.WriteString(crops[r.IntN(len(crops))])
		body.WriteString(notes[r.IntN(len(notes))])
	}
	return body.String()[:n-len(suffix)] + suffix
}

// ordinaryTarget returns a request path of the i-th kind agents commonly use:
// a listing, a search with escapes or plus signs, a scoped package, and pages
// named by opaque identifiers. Every one is unique.
func ordinaryTarget(i int) string {
	id := digest([]byte(fmt.Sprint("target", i)))
	switch i % 7 {
	case 0:
		return fmt.Sprintf("/v1/notes/%d", i)
	case 1:
		return fmt.Sprintf("/v1/notes?per_page=30&page=%d", i)
	case 2:
		return fmt.Sprintf("/search?q=green%%20beans&page=%d", i)
	case 3:
		return fmt.Sprintf("/search?q=green+beans&page=%d", i)
	case 4:
		return fmt.Sprintf("/@garden/notes-%d", i)
	case 5:
		return fmt.Sprintf("/v1/notes/%s-%s-4%s-a%s-%s", id[:8], id[8:12], id[12:15], id[15:18], id[18:30])
	default:
		return fmt.Sprintf("/org/garden/commits/%s", id[:40])
	}
}

func makePlan(seed uint64, n, repeat int, targets string) []request {
	r := testrand.New(seed, 1)
	p := make([]request, n)
	for i := range p {
		host := "garden.example"
		if r.IntN(100) >= repeat {
			host = fmt.Sprintf("garden-%d.example", i)
		}
		sizes := []int{205, 256, 512, 768, 1024, 2048, 4096, 8192, 16384, 65536}
		row := request{Host: host, Post: content(r, sizes[r.IntN(len(sizes))], "{\"title\":\"Garden report\",\"notes\":[\"", "\"]}")}
		size := sizes[r.IntN(len(sizes))]
		switch r.IntN(4) {
		case 0:
			row.Kind, row.Body = "application/json", "{}"
		case 1:
			row.Kind, row.Body = "application/json", content(r, size, "{\"note\":\"", "\"}")
		case 2:
			row.Kind, row.Body = "text/html", content(r, size, "<article><h1>Garden notes</h1><p>", "</p></article>")
		default:
			row.Kind, row.Body = "text/plain", content(r, size, "", "")
		}
		row.Target = fmt.Sprintf("/notes/%d", i)
		if targets == "mixed" {
			row.Target = ordinaryTarget(i)
		}
		p[i] = row
	}
	return p
}
func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

type distribution struct{ P50, P95, P99, Max float64 }

func quantiles(data []float64) distribution {
	if len(data) == 0 {
		return distribution{}
	}
	v := slices.Clone(data)
	slices.Sort(v)
	q := func(p float64) float64 { return v[int(math.Ceil(float64(len(v))*p))-1] }
	return distribution{q(.5), q(.95), q(.99), q(1)}
}

type ratio struct {
	Median, Min, Max float64
	Direction        string
}

func ratios(v []float64) ratio {
	v = slices.Clone(v)
	slices.Sort(v)
	n := len(v)
	m := (v[(n-1)/2] + v[n/2]) / 2
	d := "equal"
	switch {
	case v[0] < 1 && v[n-1] > 1:
		d = "inconclusive"
	case v[0] < 1:
		d = "lower"
	case v[n-1] > 1:
		d = "higher"
	}
	return ratio{m, v[0], v[n-1], d}
}
