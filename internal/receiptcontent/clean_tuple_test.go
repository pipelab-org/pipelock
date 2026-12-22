// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receiptcontent

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testrules"
)

type cancelOnErrCheck struct {
	context.Context
	checks int
	at     int
}

func TestCleanTupleConcurrent(t *testing.T) {
	cached, err := NewCachedDetector(func(ctx context.Context, _ string) scanner.TextDLPResult {
		return scanner.TextDLPResult{Clean: ctx.Err() == nil, Incomplete: ctx.Err() != nil}
	}, DefaultCleanCacheEntries)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ProjectUnproven([]byte(`{"a":"alpha","b":"beta","c":"gamma"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	p.atoms[0].Fixed = true
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 5 {
				report, scanErr := cached.Scan(t.Context(), p)
				if scanErr != nil || !report.Clean() {
					t.Errorf("scan: report=%+v err=%v", report, scanErr)
				}
			}
		})
	}
	wg.Wait()
}

func TestCleanTupleRejectsEarlierInformationalMatches(t *testing.T) {
	cached, err := NewCachedDetector(func(_ context.Context, text string) scanner.TextDLPResult {
		result := scanner.TextDLPResult{Clean: true}
		if text == "alpha" {
			result.InformationalMatches = []scanner.TextDLPMatch{{PatternName: "example", Warn: true}}
		}
		return result
	}, DefaultCleanCacheEntries)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ProjectUnproven([]byte(`{"a":"alpha","b":"beta","c":"gamma"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	p.atoms[0].Fixed = true
	report, err := cached.Scan(t.Context(), p)
	if err != nil || len(report.InformationalMatches) == 0 {
		t.Fatalf("scan: report=%+v err=%v", report, err)
	}
	if len(cached.tuples.entries) != 0 || len(cached.bridgeTuples.entries) != 0 {
		t.Fatal("recorded a clean tuple despite an informational match")
	}
}

func TestCleanTupleScannerGenerationIsolation(t *testing.T) {
	p, err := ProjectUnproven([]byte(`{"a":"alpha","b":"separator","c":"beta"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	old, err := NewCachedDetector(func(context.Context, string) scanner.TextDLPResult {
		return scanner.TextDLPResult{Clean: true}
	}, DefaultCleanCacheEntries)
	if err != nil {
		t.Fatal(err)
	}
	if report, scanErr := old.Scan(t.Context(), p); scanErr != nil || !report.Clean() || len(old.tuples.entries) == 0 {
		t.Fatalf("warm old generation: report=%+v err=%v", report, scanErr)
	}
	fresh, err := NewCachedDetector(func(_ context.Context, text string) scanner.TextDLPResult {
		if text == "alphabeta" {
			return scanner.TextDLPResult{Matches: []scanner.TextDLPMatch{{PatternName: "new generation"}}}
		}
		return scanner.TextDLPResult{Clean: true}
	}, DefaultCleanCacheEntries)
	if err != nil {
		t.Fatal(err)
	}
	report, err := fresh.Scan(t.Context(), p)
	if err != nil || report.Clean() {
		t.Fatalf("new generation missed a fragment: report=%+v err=%v", report, err)
	}
}

func (c *cancelOnErrCheck) Err() error {
	c.checks++
	if c.checks >= c.at {
		return context.Canceled
	}
	return nil
}

func TestCleanTupleSkipCancellationBoundaries(t *testing.T) {
	for _, at := range []int{1, 2} {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			ctx := &cancelOnErrCheck{Context: t.Context(), at: at}
			det := func(context.Context, string) scanner.TextDLPResult {
				t.Fatal("covered combinations must not invoke the detector")
				return scanner.TextDLPResult{}
			}
			_, err := combineFragmentsWithSkip(ctx, det, []string{"a", "b"}, nil, nil, 2, []bool{true, true}, nil)
			if !errors.Is(err, scanner.ErrTextDLPIncomplete) {
				t.Fatalf("got %v, want incomplete", err)
			}
		})
	}
}

func TestCleanTupleCacheDifferentialAndCancellation(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	testrules.MergeHealthcare(t, cfg)
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Synthetic Keyword Token", Regex: `\bKWTOK-[0-9]{8}\b`, Severity: config.SeverityHigh, Keywords: []string{"secretkey"}})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	cached, err := NewCachedDetector(sc.ScanTextForReceiptDLP, DefaultCleanCacheEntries)
	if err != nil {
		t.Fatal(err)
	}

	makeDetail := func(fields map[string]string) []byte {
		var b strings.Builder
		b.WriteByte('{')
		first := true
		for k, v := range fields {
			if !first {
				b.WriteByte(',')
			}
			first = false
			fmt.Fprintf(&b, "%q:%q", k, v)
		}
		b.WriteByte('}')
		return []byte(b.String())
	}

	baseFields := func(reqID string) map[string]string {
		return map[string]string{
			"a_actor":   "pipelock",
			"d_layer":   "mcp_tool_policy",
			"g_req_id":  reqID,
			"h_session": "sample-workspace",
			"i_target":  "read_sample",
		}
	}

	ghp := "ghp_" + strings.Repeat("b", 36)
	b64Ghp := base64.RawURLEncoding.EncodeToString([]byte(ghp))
	b32Ghp := base32.StdEncoding.EncodeToString([]byte(ghp))
	hexGhp := hex.EncodeToString([]byte(ghp))
	card := "4532" + "0151" + "1283" + "0366"

	cases := []struct {
		name   string
		fields map[string]string
	}{
		{name: "keyword-gated", fields: baseFields("secretkey KWTOK-12345678")},
		{name: "fullwidth-card", fields: baseFields("４５３２" + "０１５１" + "１２８３" + "０３６６")},
		{name: "json-escaped-card", fields: baseFields(`{"card":"\u0034\u0035\u0033\u0032\u0030\u0031\u0035\u0031\u0031\u0032\u0038\u0033\u0030\u0033\u0036\u0036"}`)},
		{name: "public-example-card", fields: baseFields("4111 " + "1111 " + "1111 " + "1111")},
		{name: "seed-comma", fields: baseFields(strings.ReplaceAll("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", " ", ","))},
		{name: "seed-dash", fields: baseFields(strings.ReplaceAll("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", " ", "-"))},
		{name: "seed-underscore", fields: baseFields(strings.ReplaceAll("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", " ", "_"))},
		{name: "seed-slash", fields: baseFields(strings.ReplaceAll("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", " ", "/"))},
		{name: "clean-1", fields: baseFields("1001")},
		{name: "clean-2-warm", fields: baseFields("1002")},
		{name: "clean-3-warm", fields: baseFields("1003")},
		{
			name: "split-ghp-with-reqid",
			fields: func() map[string]string {
				m := baseFields(ghp[:10])
				m["h_session"] = ghp[10:25]
				m["i_target"] = ghp[25:]
				return m
			}(),
		},
		{
			name: "split-b64-ghp-2-parts",
			fields: func() map[string]string {
				m := baseFields(b64Ghp[:len(b64Ghp)/2])
				m["i_target"] = b64Ghp[len(b64Ghp)/2:]
				return m
			}(),
		},
		{
			name: "split-b32-ghp-2-parts",
			fields: func() map[string]string {
				m := baseFields(b32Ghp[:len(b32Ghp)/2])
				m["i_target"] = b32Ghp[len(b32Ghp)/2:]
				return m
			}(),
		},
		{
			name: "split-hex-ghp-2-parts",
			fields: func() map[string]string {
				m := baseFields(hexGhp[:len(hexGhp)/2])
				m["i_target"] = hexGhp[len(hexGhp)/2:]
				return m
			}(),
		},
		{
			name: "same-text-different-paths",
			fields: func() map[string]string {
				m := baseFields("same fragment")
				m["i_target"] = "same fragment"
				return m
			}(),
		},
		{
			name: "split-card-across-3-parts",
			fields: func() map[string]string {
				m := baseFields(card[:6])
				m["a_actor"] = card[6:11]
				m["i_target"] = card[11:]
				return m
			}(),
		},
		{
			name: "split-healthcare-phone",
			fields: func() map[string]string {
				m := baseFields(" (212) ")
				m["i_target"] = "867-5309 "
				return m
			}(),
		},
		{
			name: "split-healthcare-ssn",
			fields: func() map[string]string {
				m := baseFields(" 123-45")
				m["i_target"] = "-6789 "
				return m
			}(),
		},
		{
			name: "split-healthcare-dea",
			fields: func() map[string]string {
				m := baseFields(" AB12")
				m["i_target"] = "34567 "
				return m
			}(),
		},
		{
			name:   "clean-after-dirty",
			fields: baseFields("1004"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proj, err := ProjectUnproven(makeDetail(tc.fields), nil)
			if err != nil {
				t.Fatal(err)
			}
			wantRep, wantErr := Scan(t.Context(), sc.ScanTextForReceiptDLP, proj)

			ctx, release := scanner.WithSharedDecodes(t.Context())
			gotRep, gotErr := cached.Scan(ctx, proj)
			release()

			if !reflect.DeepEqual(gotErr, wantErr) {
				t.Fatalf("err mismatch: got %v, want %v", gotErr, wantErr)
			}
			if !reflect.DeepEqual(gotRep, wantRep) {
				t.Fatalf("report mismatch:\ngot  = %+v\nwant = %+v", gotRep, wantRep)
			}
			if strings.HasPrefix(tc.name, "split-") && wantErr == nil && wantRep.Clean() {
				t.Fatal("reference scan missed the split secret")
			}
		})
	}

	// Cancellation tests on fully-warm clean-tuple cache.
	t.Run("pre-canceled-identical-tuple", func(t *testing.T) {
		proj, err := ProjectUnproven(makeDetail(baseFields("1004")), nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err = cached.Scan(ctx, proj)
		if !errors.Is(err, scanner.ErrTextDLPIncomplete) {
			t.Fatalf("pre-canceled scan err = %v, want ErrTextDLPIncomplete", err)
		}
	})

	t.Run("mid-scan-cancel-in-combineFragments", func(t *testing.T) {
		for _, cancelAfter := range []int{1, 5, 25} {
			t.Run(fmt.Sprintf("after-%d", cancelAfter), func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var calls int
				armed := false
				localCached, err := NewCachedDetector(func(c context.Context, text string) scanner.TextDLPResult {
					calls++
					if armed && calls == cancelAfter {
						cancel()
					}
					return sc.ScanTextForReceiptDLP(c, text)
				}, DefaultCleanCacheEntries)
				if err != nil {
					t.Fatal(err)
				}
				// Warm one clean receipt first so clean-tuple skip is active.
				warmProj, err := ProjectUnproven(makeDetail(baseFields("warm-cancel")), nil)
				if err != nil {
					t.Fatal(err)
				}
				if rep, err := localCached.Scan(t.Context(), warmProj); err != nil || !rep.Clean() {
					t.Fatalf("warm scan failed: rep=%+v err=%v", rep, err)
				}
				// Now scan with a new request ID and cancel mid-way.
				calls = 0
				armed = true
				if ctx.Err() != nil {
					t.Fatalf("ctx canceled before the measured scan: %v", ctx.Err())
				}
				proj, err := ProjectUnproven(makeDetail(baseFields(fmt.Sprintf("new-cancel-%d", cancelAfter))), nil)
				if err != nil {
					t.Fatal(err)
				}
				_, err = localCached.Scan(ctx, proj)
				if !errors.Is(err, scanner.ErrTextDLPIncomplete) {
					t.Fatalf("mid-scan cancel after %d calls: err = %v, want ErrTextDLPIncomplete", cancelAfter, err)
				}
			})
		}
	})

	t.Run("informational-match-not-cached-as-clean-tuple", func(t *testing.T) {
		var calls int
		infoDet := func(ctx context.Context, text string) scanner.TextDLPResult {
			if ctx.Err() != nil {
				return scanner.TextDLPResult{Incomplete: true}
			}
			calls++
			if strings.Contains(text, "pipelockmcp_tool_policy") {
				return scanner.TextDLPResult{
					Clean: true,
					InformationalMatches: []scanner.TextDLPMatch{
						{PatternName: "Synthetic Info", Severity: "info", Warn: true},
					},
				}
			}
			return scanner.TextDLPResult{Clean: true}
		}
		infoCached, err := NewCachedDetector(infoDet, DefaultCleanCacheEntries)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 2 {
			proj, err := ProjectUnproven(makeDetail(baseFields(fmt.Sprintf("info-%d", i))), nil)
			if err != nil {
				t.Fatal(err)
			}
			rep, err := infoCached.Scan(t.Context(), proj)
			if err != nil || !rep.Clean() {
				t.Fatalf("iter %d: rep=%+v err=%v", i, rep, err)
			}
			if len(rep.InformationalMatches) == 0 {
				t.Fatalf("iter %d: informational match dropped by clean-tuple cache", i)
			}
		}
	})
}

func TestCleanTuplePublicExampleInformationalParity(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	cached, err := NewCachedDetector(sc.ScanTextForDLP, DefaultCleanCacheEntries)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ProjectUnproven([]byte(`{"card":"`+strings.Repeat("4242", 4)+`"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	want, wantErr := Scan(t.Context(), sc.ScanTextForDLP, p)
	got, gotErr := cached.Scan(t.Context(), p)
	if !reflect.DeepEqual(gotErr, wantErr) || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v; want %+v, %v", got, gotErr, want, wantErr)
	}
	if len(want.InformationalMatches) == 0 {
		t.Fatal("reference did not report the public example as informational")
	}
}

func TestCleanBridgeTupleWideReuse(t *testing.T) {
	const bridge = "fixed-bridge"
	const source = "unchanged-source"
	const target = "new-target"
	var scans int
	det := func(_ context.Context, text string) scanner.TextDLPResult {
		scans++
		if text == source+bridge+target {
			return scanner.TextDLPResult{Matches: []scanner.TextDLPMatch{{PatternName: "fixture"}}}
		}
		return scanner.TextDLPResult{Clean: true}
	}
	cached, err := NewCachedDetector(det, DefaultCleanCacheEntries)
	if err != nil {
		t.Fatal(err)
	}
	p := &Projection{atoms: []Atom{
		{Text: source, Path: "/source"},
		{Text: bridge, Path: "/bridge", Fixed: true, BridgeOnly: true},
		{Text: "initial-target", Path: "/target"},
	}}
	for i := range 10 {
		p.atoms = append(p.atoms,
			Atom{Text: fmt.Sprintf("source-uri-%d", i)},
			Atom{Text: fmt.Sprintf("source-label-%d", i)},
		)
	}
	warm, err := scanWithCleanCache(t.Context(), det, p, cached)
	if err != nil || !warm.Clean() {
		t.Fatalf("warm: report=%+v err=%v", warm, err)
	}
	p.atoms[2].Text = "another-clean-target"
	scans = 0
	got, gotErr := scanWithCleanCache(t.Context(), det, p, cached)
	warmCalls := scans
	scans = 0
	want, wantErr := Scan(t.Context(), det, p)
	assertExactOracleParity(t, "wide-reuse", want, wantErr, got, gotErr)
	if warmCalls >= scans/2 {
		t.Fatalf("warm enumeration used %d detector calls; cold used %d", warmCalls, scans)
	}
	p.atoms[2].Text = target
	got, gotErr = scanWithCleanCache(t.Context(), det, p, cached)
	want, wantErr = Scan(t.Context(), det, p)
	assertExactOracleParity(t, "wide-novel-target", want, wantErr, got, gotErr)
	if gotErr != nil || got.Clean() || !reflect.DeepEqual(got.Findings[0].Paths, []string{"/source", "/bridge", "/target"}) {
		t.Fatalf("split source, bridge and target: report=%+v err=%v", got, gotErr)
	}
}

func TestCleanBridgeTupleProjectionOrder(t *testing.T) {
	det := func(_ context.Context, text string) scanner.TextDLPResult {
		if text == "left-fixed-middle-right" {
			return scanner.TextDLPResult{Matches: []scanner.TextDLPMatch{{PatternName: "fixture"}}}
		}
		return scanner.TextDLPResult{Clean: true}
	}
	cached, err := NewCachedDetector(det, DefaultCleanCacheEntries)
	if err != nil {
		t.Fatal(err)
	}
	p := &Projection{atoms: []Atom{
		{Text: "left-", Path: "/left"},
		{Text: "middle-", Path: "/middle"},
		{Text: "fixed-", Path: "/fixed", Fixed: true, BridgeOnly: true},
		{Text: "right", Path: "/right"},
	}}
	warm, err := cached.Scan(t.Context(), p)
	if err != nil || !warm.Clean() {
		t.Fatalf("warm: report=%+v err=%v", warm, err)
	}
	p.atoms[1], p.atoms[2] = p.atoms[2], p.atoms[1]
	got, gotErr := cached.Scan(t.Context(), p)
	want, wantErr := Scan(t.Context(), det, p)
	assertExactOracleParity(t, "bridge-order", want, wantErr, got, gotErr)
	if gotErr != nil || got.Clean() || !reflect.DeepEqual(got.Findings[0].Paths, []string{"/left", "/fixed", "/middle", "/right"}) {
		t.Fatalf("reordered bridge: report=%+v err=%v", got, gotErr)
	}
}
