// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

// benignTargetShapes are ordinary request URLs that differ in what a receipt's
// content scan has to consider: plain paths, escapes, plus signs, scoped
// package names and opaque identifiers.
var benignTargetShapes = []struct {
	name string
	url  func(i int) string
}{
	{"path", func(i int) string { return fmt.Sprintf("https://api%d.vendor.example/v1/items/%d", i%7, i) }},
	{"query", func(i int) string {
		return fmt.Sprintf("https://api%d.vendor.example/v1/items?per_page=30&page=%d", i%7, i)
	}},
	{"escaped", func(i int) string {
		return fmt.Sprintf("https://api%d.vendor.example/search?q=hello%%20world&page=%d", i%7, i)
	}},
	{"plus", func(i int) string {
		return fmt.Sprintf("https://api%d.vendor.example/search?q=hello+world&page=%d", i%7, i)
	}},
	{"scoped", func(i int) string { return fmt.Sprintf("https://registry%d.vendor.example/@scope/pkg-%d", i%7, i) }},
	{"identifier", func(i int) string {
		sum := sha256.Sum256([]byte(fmt.Sprint("item", i)))
		return fmt.Sprintf("https://api%d.vendor.example/v1/items/%x-%x-4%x-a%x-%x", i%7, sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
	}},
	{"commit", func(i int) string {
		sum := sha256.Sum256([]byte(fmt.Sprint("commit", i)))
		return fmt.Sprintf("https://git%d.vendor.example/org/repo/commits/%x", i%7, sum[:20])
	}},
}

// BenchmarkEmissionByTargetShape emits receipts for a session that keeps
// visiting new pages of one shape, so the newest ten become its sources.
func BenchmarkEmissionByTargetShape(b *testing.B) {
	for _, shape := range benignTargetShapes {
		b.Run(shape.name, func(b *testing.B) {
			em := benignBridgeEmitter(b)
			opts := benignBridgeOptions(10)
			b.ReportAllocs()
			for i := 100; b.Loop(); i++ {
				opts.ActionID = NewActionID()
				opts.Target = shape.url(i)
				for k := range opts.RecentTaintSources {
					opts.RecentTaintSources[k].URL = shape.url(i - k - 1)
				}
				if err := em.EmitDurable(opts); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
